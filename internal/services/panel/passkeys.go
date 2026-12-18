package panel

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/go-webauthn/webauthn/protocol"
	wa "github.com/go-webauthn/webauthn/webauthn"
	"github.com/tokinx/singbox-panel/internal/domain/model"
	"gorm.io/gorm"
)

type keyInfo struct {
	ID       string     `json:"id"`
	Name     string     `json:"name"`
	Created  time.Time  `json:"created"`
	LastUsed *time.Time `json:"last_used"`
}

type storedKey struct {
	keyInfo
	Credential wa.Credential
}

type keySet struct {
	Handle string
	Keys   []storedKey
}

type keyOwner struct {
	keySet
	name string
}

func (o keyOwner) WebAuthnID() []byte { return []byte(o.Handle) }

func (o keyOwner) WebAuthnName() string { return o.name }

func (o keyOwner) WebAuthnDisplayName() string { return o.name }

func (o keyOwner) WebAuthnCredentials() []wa.Credential {
	creds := make([]wa.Credential, 0, len(o.Keys))
	for _, k := range o.Keys {
		creds = append(creds, k.Credential)
	}
	return creds
}

func singleAdmin(db *gorm.DB) (model.User, error) {
	var users []model.User
	if err := db.Where("role = ?", model.RoleAdmin).Limit(2).Find(&users).Error; err != nil {
		return model.User{}, err
	}
	if len(users) != 1 || !userActive(&users[0]) {
		return model.User{}, errors.New("需要唯一且有效的管理员")
	}
	return users[0], nil
}

func sameSession(c *gin.Context, u *model.User) bool {
	v, _ := c.Get("session_claims")
	claims, ok := v.(*Claims)
	return ok && claims.UID == u.ID && claims.Ver == u.TokenVersion
}

func (a *App) authMode(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	u, err := singleAdmin(a.db)
	if err != nil {
		c.JSON(503, gin.H{"error": "无法读取管理员登录方式"})
		return
	}
	c.JSON(200, gin.H{"passkey": u.Passkeys != ""})
}

func (a *App) relyingParty() (*wa.WebAuthn, error) {
	u, err := url.Parse(strings.ToLower(a.baseURL()))
	if err != nil || u.Hostname() == "" || net.ParseIP(u.Hostname()) != nil || u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" || (u.Scheme != "https" && !(u.Scheme == "http" && u.Hostname() == "localhost")) {
		return nil, errors.New("请将面板地址配置为 HTTPS 域名")
	}
	if u.Port() == "443" && u.Scheme == "https" || u.Port() == "80" && u.Scheme == "http" {
		u.Host = u.Hostname()
	}
	return wa.New(&wa.Config{RPID: u.Hostname(), RPDisplayName: "SingBox Panel", RPOrigins: []string{u.String()},
		AuthenticatorSelection: protocol.AuthenticatorSelection{UserVerification: protocol.VerificationRequired, ResidentKey: protocol.ResidentKeyRequirementRequired}})
}

func (a *App) listPasskeys(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	u, err := singleAdmin(a.db)
	var set keySet
	if err != nil || !sameSession(c, &u) || (u.Passkeys != "" && (json.Unmarshal([]byte(u.Passkeys), &set) != nil || len(set.Keys) == 0)) {
		c.JSON(409, gin.H{"error": "无法读取通行密钥"})
		return
	}
	infos := make([]keyInfo, 0, len(set.Keys))
	for _, k := range set.Keys {
		infos = append(infos, k.keyInfo)
	}
	rp, err := a.relyingParty()
	origin := ""
	if err == nil {
		origin = rp.Config.RPOrigins[0]
	}
	c.JSON(200, gin.H{"keys": infos, "origin": origin})
}

// Only the opaque ticket leaves the server. Consume it before verifying the
// response so simultaneous requests cannot replay a challenge or change intent.
type keyFlow struct {
	uid, version                       uint
	action, step, name, target, handle string
	pending                            *wa.Credential
	session                            wa.SessionData
	expires                            time.Time
}

type flowStore struct {
	mu      sync.Mutex
	entries map[string]keyFlow
}

func (s *flowStore) put(f keyFlow) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.entries == nil {
		s.entries = make(map[string]keyFlow)
	}
	now := time.Now()
	public := 0
	for id, v := range s.entries {
		if !v.expires.After(now) {
			delete(s.entries, id)
		} else if v.action == "login" {
			public++
		}
	}
	if len(s.entries) >= 512 || (f.action == "login" && public >= 480) {
		return ""
	}
	id := randHex(32)
	f.expires = now.Add(2 * time.Minute)
	s.entries[id] = f
	return id
}

func (s *flowStore) take(id string) (keyFlow, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	f, ok := s.entries[id]
	delete(s.entries, id)
	return f, ok && f.expires.After(time.Now())
}

type keyRequest struct {
	Action   string          `json:"action"`
	Password string          `json:"password"`
	Name     string          `json:"name"`
	Target   string          `json:"target"`
	Ticket   string          `json:"ticket"`
	Response json.RawMessage `json:"response"`
}

func rejectKey(c *gin.Context) {
	c.JSON(400, gin.H{"error": "通行密钥验证失败或已过期，请重试"})
}

func (a *App) passkeyRequest(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	var req keyRequest
	if !bindJSONLimit(c, &req, 128<<10) {
		return
	}
	public := c.FullPath() == "/api/auth/passkey"
	if public && a.login != nil {
		key := "passkey:" + clientIP(c)
		if wait := a.login.retryAfterHard(key, ipHardFails); wait > 0 {
			tooMany(c, wait)
			return
		}
		if req.Ticket == "" {
			a.login.fail(key)
		}
	}
	var f keyFlow
	if req.Ticket != "" {
		var ok bool
		f, ok = a.passkeyFlows.take(req.Ticket)
		if !ok || public != (f.action == "login") {
			if public && a.login != nil {
				a.login.fail("passkey:" + clientIP(c))
			}
			rejectKey(c)
			return
		}
	}
	rp, err := a.relyingParty()
	if err != nil {
		c.JSON(400, gin.H{"error": "请检查面板 HTTPS 域名配置"})
		return
	}
	u, err := singleAdmin(a.db)
	if err != nil || (!public && !sameSession(c, &u)) {
		rejectKey(c)
		return
	}
	owner := keyOwner{name: u.Email}
	if u.Passkeys != "" && (json.Unmarshal([]byte(u.Passkeys), &owner.keySet) != nil || len(owner.Keys) == 0 || owner.Handle == "") {
		rejectKey(c)
		return
	}
	if req.Ticket == "" {
		if public != (req.Action == "login") {
			rejectKey(c)
			return
		}
		a.beginKey(c, rp, u, owner, req)
		return
	}
	if f.uid != u.ID || f.version != u.TokenVersion {
		rejectKey(c)
		return
	}
	owner.Handle = f.handle
	c.Request.Body = io.NopCloser(bytes.NewReader(req.Response))
	a.completeKey(c, rp, u, owner, f)
}

func (a *App) beginKey(c *gin.Context, rp *wa.WebAuthn, u model.User, o keyOwner, r keyRequest) {
	f := keyFlow{uid: u.ID, version: u.TokenVersion, action: r.Action, step: "verify", target: r.Target, name: strings.TrimSpace(r.Name), handle: o.Handle}
	switch r.Action {
	case "add":
		if len(o.Keys) >= 10 || f.name == "" || len([]rune(f.name)) > 64 {
			c.JSON(400, gin.H{"error": "请检查密钥名称或数量（最多 10 把）"})
			return
		}
		if len(o.Keys) == 0 {
			guard := "chpw:" + strconv.FormatUint(uint64(u.ID), 10)
			if a.login != nil {
				if wait := a.login.retryAfter(guard); wait > 0 {
					tooMany(c, wait)
					return
				}
			}
			if validateNewPassword(r.Password) != nil || !checkPassword(u.Password, r.Password) {
				if a.login != nil {
					a.login.fail(guard)
				}
				c.JSON(400, gin.H{"error": "当前密码不正确"})
				return
			}
			if a.login != nil {
				a.login.succeed(guard)
			}
			f.step = "register"
			f.handle = randHex(32)
			o.Handle = f.handle
		}
	case "remove":
		if len(o.Keys) < 2 || keyIndex(o.Keys, r.Target) < 0 {
			rejectKey(c)
			return
		}
	case "login", "disable":
		if len(o.Keys) == 0 {
			rejectKey(c)
			return
		}
	default:
		rejectKey(c)
		return
	}
	a.challenge(c, rp, o, f)
}

func keyIndex(keys []storedKey, id string) int {
	for i, k := range keys {
		if k.ID == id {
			return i
		}
	}
	return -1
}

func (a *App) challenge(c *gin.Context, rp *wa.WebAuthn, o keyOwner, f keyFlow) {
	var options any
	var session *wa.SessionData
	var err error
	switch f.step {
	case "register":
		options, session, err = rp.BeginRegistration(o, wa.WithExclusions(wa.Credentials(o.WebAuthnCredentials()).CredentialDescriptors()), wa.WithResidentKeyRequirement(protocol.ResidentKeyRequirementRequired))
	default:
		// Confirm through the same discoverable flow used on the login page.
		if f.action == "login" || f.step == "confirm" {
			options, session, err = rp.BeginDiscoverableLogin(wa.WithUserVerification(protocol.VerificationRequired))
		} else {
			options, session, err = rp.BeginLogin(o, wa.WithUserVerification(protocol.VerificationRequired))
		}
	}
	if err != nil {
		rejectKey(c)
		return
	}
	f.session = *session
	id := a.passkeyFlows.put(f)
	if id == "" {
		c.JSON(429, gin.H{"error": "验证请求过多，请稍后再试"})
		return
	}
	c.JSON(200, gin.H{"ticket": id, "step": f.step, "options": options})
}

func (a *App) completeKey(c *gin.Context, rp *wa.WebAuthn, u model.User, o keyOwner, f keyFlow) {
	if f.step == "register" {
		cred, err := rp.FinishRegistration(o, f.session, c.Request)
		if err != nil || !cred.Flags.UserVerified {
			rejectKey(c)
			return
		}
		for _, k := range o.Keys {
			if bytes.Equal(k.Credential.ID, cred.ID) {
				rejectKey(c)
				return
			}
		}
		f.pending = cred
		f.step = "confirm"
		a.challenge(c, rp, o, f)
		return
	}
	var cred *wa.Credential
	var err error
	verifier := o
	if f.step == "confirm" {
		verifier.Keys = []storedKey{{Credential: *f.pending}}
	}
	if f.action == "login" || f.step == "confirm" {
		cred, err = rp.FinishDiscoverableLogin(func(_, handle []byte) (wa.User, error) {
			if !bytes.Equal(handle, o.WebAuthnID()) {
				return nil, errors.New("unknown handle")
			}
			return verifier, nil
		}, f.session, c.Request)
	} else {
		cred, err = rp.FinishLogin(verifier, f.session, c.Request)
	}
	if err != nil || !cred.Flags.UserVerified || cred.Authenticator.CloneWarning {
		rejectKey(c)
		return
	}
	now := time.Now().UTC()
	if f.step == "confirm" {
		o.Keys = append(o.Keys, storedKey{keyInfo: keyInfo{ID: randHex(16), Name: f.name, Created: now, LastUsed: &now}, Credential: *cred})
	} else {
		for i, k := range o.Keys {
			if bytes.Equal(k.Credential.ID, cred.ID) {
				o.Keys[i].Credential = *cred
				o.Keys[i].LastUsed = &now
			}
		}
		switch f.action {
		case "add":
			f.step = "register"
			a.challenge(c, rp, o, f)
			return
		case "remove":
			i := keyIndex(o.Keys, f.target)
			if len(o.Keys) < 2 || i < 0 {
				rejectKey(c)
				return
			}
			o.Keys = append(o.Keys[:i], o.Keys[i+1:]...)
		case "disable":
			o.Keys = nil
		}
	}
	if f.action != "login" {
		unlock, ok := a.tryMaintenanceRequest(c)
		if !ok {
			return
		}
		defer unlock()
	}
	if err := saveKeys(a.db, &u, o.keySet, f.action != "login"); err != nil {
		c.JSON(409, gin.H{"error": "无法保存密钥，登录状态可能已变化，请重试"})
		return
	}
	if f.action == "login" {
		if a.login != nil {
			a.login.succeed("passkey:" + clientIP(c))
		}
		a.finishLogin(c, u)
		return
	}
	log.Printf("admin %d passkey %s", u.ID, f.action)
	c.JSON(200, gin.H{"ok": true})
}

// Compare both the session generation and credential snapshot so a late
// assertion can never undo a reset, removal or newer authenticator counter.
func saveKeys(db *gorm.DB, u *model.User, set keySet, revoke bool) error {
	encoded := ""
	if len(set.Keys) > 0 {
		b, err := json.Marshal(set)
		if err != nil {
			return err
		}
		encoded = string(b)
	}
	changes := map[string]any{"passkeys": encoded}
	if revoke {
		changes["token_version"] = gorm.Expr("token_version + 1")
	}
	result := db.Model(&model.User{}).Where("id = ? AND role = ? AND token_version = ? AND COALESCE(passkeys,'') = ?", u.ID, model.RoleAdmin, u.TokenVersion, u.Passkeys).UpdateColumns(changes)
	if result.Error != nil {
		return result.Error
	}
	if result.RowsAffected != 1 {
		return errPasswordChangedConcurrently
	}
	return nil
}
