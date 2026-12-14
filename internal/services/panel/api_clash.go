package panel

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/gin-gonic/gin"
	"gorm.io/gorm"

	"github.com/tokinx/singbox-panel/internal/domain/clashrender"
	"github.com/tokinx/singbox-panel/internal/domain/model"
)

const (
	clashBuiltinMetaOverrideKey = "clash_builtin_meta_override"
	clashDefaultConfigKey       = "clash_default_config"
	clashBuiltinMetaDefaultID   = "meta-default"
	clashBuiltinMetaDefaultName = "Clash.Meta 默认模板"
	clashTemplateModeBuiltin    = "builtin"
	clashTemplateModeCustom     = "custom"
	clashUserModeInherit        = "inherit"
	clashUserModeCustom         = "custom"
)

// ClashBuiltinTemplate represents the built-in Clash.Meta template and its override state.
type ClashBuiltinTemplate struct {
	ID         string `json:"id"`
	Name       string `json:"name"`
	Content    string `json:"content"`
	IsModified bool   `json:"is_modified"`
}

// ClashConfig is the persisted Clash.Meta configuration for global defaults or a user override.
type ClashConfig struct {
	TemplateMode string              `json:"template_mode"`
	TemplateID   string              `json:"template_id"`
	Options      clashrender.Options `json:"options"`
	Routing      clashrender.Routing `json:"routing"`
	OverrideYAML string              `json:"override_yaml"`
}

type storedUserClashConfig struct {
	Mode   string      `json:"mode"`
	Config ClashConfig `json:"config"`
}

// UserClashConfigResponse is returned by GET/PUT /api/admin/users/:id/clash-config.
type UserClashConfigResponse struct {
	Mode      string      `json:"mode"`
	Config    ClashConfig `json:"config"`
	Effective ClashConfig `json:"effective"`
}

type clashTemplateReq struct {
	Name    string `json:"name"`
	Content string `json:"content"`
	Remark  string `json:"remark"`
}

type clashBuiltinUpdateReq struct {
	Content string `json:"content"`
}

type userClashConfigReq struct {
	Mode   string      `json:"mode"`
	Config ClashConfig `json:"config"`
}

type clashPreviewReq struct {
	UserID uint                `json:"user_id"`
	Config *userClashConfigReq `json:"config"`
}

type clashPreviewResponse struct {
	YAML              string   `json:"yaml"`
	ProxyCount        int      `json:"proxy_count"`
	CountryGroupCount int      `json:"country_group_count"`
	Warnings          []string `json:"warnings"`
}

func defaultClashConfig() ClashConfig {
	return ClashConfig{
		TemplateMode: clashTemplateModeBuiltin,
		TemplateID:   clashBuiltinMetaDefaultID,
		Options: clashrender.Options{
			NodeList:         false,
			CountryGroupMode: string(clashrender.CountryGroupSelect),
			AutoFlag:         false,
			IPv4Prefer:       false,
		},
		Routing: clashrender.Routing{
			RuleProviders: []clashrender.RuleProvider{},
			Rules:         []clashrender.CustomRule{},
		},
		OverrideYAML: "",
	}
}

func normalizeClashConfig(cfg ClashConfig) ClashConfig {
	mode := strings.ToLower(strings.TrimSpace(cfg.TemplateMode))
	if mode == "" {
		mode = clashTemplateModeBuiltin
	}
	templateID := strings.TrimSpace(cfg.TemplateID)
	if mode == clashTemplateModeBuiltin && templateID == "" {
		templateID = clashBuiltinMetaDefaultID
	}

	groupMode := strings.ToLower(strings.TrimSpace(cfg.Options.CountryGroupMode))
	if groupMode == "" {
		groupMode = string(clashrender.CountryGroupSelect)
	}

	providers := make([]clashrender.RuleProvider, 0, len(cfg.Routing.RuleProviders))
	for _, p := range cfg.Routing.RuleProviders {
		enabled := p.IsEnabled()
		behavior := strings.ToLower(strings.TrimSpace(p.Behavior))
		if behavior == "" {
			behavior = "domain"
		}
		providers = append(providers, clashrender.RuleProvider{
			Enabled:  &enabled,
			Name:     strings.TrimSpace(p.Name),
			Behavior: behavior,
			URL:      strings.TrimSpace(p.URL),
			Group:    strings.TrimSpace(p.Group),
			Prepend:  p.Prepend,
		})
	}

	rules := make([]clashrender.CustomRule, 0, len(cfg.Routing.Rules))
	for _, r := range cfg.Routing.Rules {
		enabled := r.IsEnabled()
		rules = append(rules, clashrender.CustomRule{
			Enabled: &enabled,
			Value:   strings.TrimSpace(r.Value),
			Prepend: r.Prepend,
		})
	}

	return ClashConfig{
		TemplateMode: mode,
		TemplateID:   templateID,
		Options: clashrender.Options{
			NodeList:         cfg.Options.NodeList,
			CountryGroupMode: groupMode,
			AutoFlag:         cfg.Options.AutoFlag,
			IPv4Prefer:       cfg.Options.IPv4Prefer,
		},
		Routing: clashrender.Routing{
			RuleProviders: providers,
			Rules:         rules,
		},
		OverrideYAML: cfg.OverrideYAML,
	}
}

func validateClashConfigShape(cfg ClashConfig, validateOverrideSyntax bool) (ClashConfig, error) {
	norm := normalizeClashConfig(cfg)

	switch norm.TemplateMode {
	case clashTemplateModeBuiltin:
		if norm.TemplateID != clashBuiltinMetaDefaultID {
			return ClashConfig{}, fmt.Errorf("内置模板仅支持 %s", clashBuiltinMetaDefaultID)
		}
	case clashTemplateModeCustom:
		id, err := strconv.ParseUint(norm.TemplateID, 10, 64)
		if err != nil || id == 0 {
			return ClashConfig{}, fmt.Errorf("自定义模板 ID 无效")
		}
	default:
		return ClashConfig{}, fmt.Errorf("template_mode 仅支持 builtin / custom")
	}

	for _, p := range norm.Routing.RuleProviders {
		switch p.Behavior {
		case "domain", "ipcidr", "classical":
		default:
			return ClashConfig{}, fmt.Errorf("rule provider behavior 仅支持 domain / ipcidr / classical")
		}
	}

	renderIn := clashrender.RenderInput{
		Options:      norm.Options,
		Routing:      norm.Routing,
		OverrideYAML: norm.OverrideYAML,
	}
	if err := renderIn.Validate(); err != nil {
		return ClashConfig{}, err
	}
	if validateOverrideSyntax {
		if err := clashrender.ValidateOverrideYAML(norm.OverrideYAML); err != nil {
			return ClashConfig{}, err
		}
	}
	return norm, nil
}

func (a *App) validateCustomTemplateExists(templateID string) error {
	id, err := strconv.ParseUint(strings.TrimSpace(templateID), 10, 64)
	if err != nil || id == 0 {
		return fmt.Errorf("自定义模板 ID 无效")
	}
	var count int64
	if err := a.db.Model(&model.ClashTemplate{}).Where("id = ?", uint(id)).Count(&count).Error; err != nil {
		return err
	}
	if count == 0 {
		return fmt.Errorf("自定义模板不存在")
	}
	return nil
}

func (a *App) builtinMetaTemplate() (ClashBuiltinTemplate, error) {
	tpl := ClashBuiltinTemplate{
		ID:         clashBuiltinMetaDefaultID,
		Name:       clashBuiltinMetaDefaultName,
		Content:    clashrender.DefaultMetaTemplate(),
		IsModified: false,
	}
	if a == nil || a.db == nil {
		return tpl, nil
	}
	var setting model.Setting
	res := a.db.Where("key = ?", clashBuiltinMetaOverrideKey).Limit(1).Find(&setting)
	if res.Error != nil {
		return tpl, res.Error
	}
	if res.RowsAffected > 0 && strings.TrimSpace(setting.Value) != "" {
		tpl.Content = setting.Value
		tpl.IsModified = true
	}
	return tpl, nil
}

func (a *App) loadDefaultClashConfig() (ClashConfig, error) {
	cfg := defaultClashConfig()
	if a == nil || a.db == nil {
		return cfg, nil
	}
	var setting model.Setting
	res := a.db.Where("key = ?", clashDefaultConfigKey).Limit(1).Find(&setting)
	if res.Error != nil {
		return cfg, res.Error
	}
	if res.RowsAffected == 0 || strings.TrimSpace(setting.Value) == "" {
		return cfg, nil
	}
	var parsed ClashConfig
	if err := json.Unmarshal([]byte(setting.Value), &parsed); err != nil {
		return cfg, nil
	}
	return normalizeClashConfig(parsed), nil
}

func parseUserStoredClashConfig(user *model.User) (string, ClashConfig) {
	mode := clashUserModeInherit
	cfg := defaultClashConfig()
	if user == nil || len(user.ClashConfig) == 0 || strings.TrimSpace(string(user.ClashConfig)) == "" || string(user.ClashConfig) == "null" {
		return mode, cfg
	}
	var stored storedUserClashConfig
	if err := json.Unmarshal(user.ClashConfig, &stored); err != nil {
		return mode, cfg
	}
	m := strings.ToLower(strings.TrimSpace(stored.Mode))
	if m == clashUserModeCustom {
		mode = clashUserModeCustom
	}
	cfg = normalizeClashConfig(stored.Config)
	return mode, cfg
}

func (a *App) buildUserClashConfigResponse(user *model.User) (UserClashConfigResponse, error) {
	globalDefault, err := a.loadDefaultClashConfig()
	if err != nil {
		return UserClashConfigResponse{}, err
	}
	mode, cfg := parseUserStoredClashConfig(user)
	effective := globalDefault
	if mode == clashUserModeCustom {
		effective = cfg
	}
	return UserClashConfigResponse{
		Mode:      mode,
		Config:    cfg,
		Effective: effective,
	}, nil
}

func (a *App) resolveUserEffectiveClashConfig(user *model.User) ClashConfig {
	globalDefault, err := a.loadDefaultClashConfig()
	if err != nil {
		globalDefault = defaultClashConfig()
	}
	mode, cfg := parseUserStoredClashConfig(user)
	if mode == clashUserModeCustom {
		return cfg
	}
	return globalDefault
}

func (a *App) resolveTemplateYAMLStrict(cfg ClashConfig) (string, error) {
	if cfg.TemplateMode == clashTemplateModeCustom {
		id, err := strconv.ParseUint(strings.TrimSpace(cfg.TemplateID), 10, 64)
		if err != nil || id == 0 {
			return "", fmt.Errorf("自定义模板 ID 无效")
		}
		var tpl model.ClashTemplate
		if err := a.db.First(&tpl, uint(id)).Error; err != nil {
			if errors.Is(err, gorm.ErrRecordNotFound) {
				return "", fmt.Errorf("自定义模板不存在")
			}
			return "", err
		}
		return tpl.Content, nil
	}
	builtin, err := a.builtinMetaTemplate()
	if err != nil {
		return "", err
	}
	return builtin.Content, nil
}

func (a *App) resolveSubscriptionTemplateYAML(cfg ClashConfig) string {
	if cfg.TemplateMode == clashTemplateModeCustom && a != nil && a.db != nil {
		if id, err := strconv.ParseUint(strings.TrimSpace(cfg.TemplateID), 10, 64); err == nil && id > 0 {
			var tpl model.ClashTemplate
			if err := a.db.First(&tpl, uint(id)).Error; err == nil && strings.TrimSpace(tpl.Content) != "" {
				return tpl.Content
			}
		}
	}
	builtin, err := a.builtinMetaTemplate()
	if err == nil && strings.TrimSpace(builtin.Content) != "" {
		return builtin.Content
	}
	return clashrender.DefaultMetaTemplate()
}

func validateTemplateInput(name, content, remark string) (string, string, error) {
	name = strings.TrimSpace(name)
	remark = strings.TrimSpace(remark)
	if name == "" {
		return "", "", fmt.Errorf("模板名称不能为空")
	}
	if utf8.RuneCountInString(name) > 128 {
		return "", "", fmt.Errorf("模板名称长度不能超过 128 个字符")
	}
	if utf8.RuneCountInString(remark) > 255 {
		return "", "", fmt.Errorf("模板备注长度不能超过 255 个字符")
	}
	if err := clashrender.ValidateTemplateYAML(content); err != nil {
		return "", "", err
	}
	return name, remark, nil
}

func (a *App) listClashTemplates(c *gin.Context) {
	builtin, err := a.builtinMetaTemplate()
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	customs := make([]model.ClashTemplate, 0)
	if err := a.db.Order("id ASC").Find(&customs).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{
		"builtin": []ClashBuiltinTemplate{builtin},
		"custom":  customs,
	})
}

func (a *App) createClashTemplate(c *gin.Context) {
	var req clashTemplateReq
	if !bindJSON(c, &req) {
		return
	}
	name, remark, err := validateTemplateInput(req.Name, req.Content, req.Remark)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	tpl := model.ClashTemplate{
		Name:    name,
		Content: req.Content,
		Remark:  remark,
	}
	if err := a.db.Create(&tpl).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusCreated, tpl)
}

func (a *App) updateClashTemplate(c *gin.Context) {
	idParam := strings.TrimSpace(c.Param("id"))
	if idParam == clashBuiltinMetaDefaultID {
		var req clashBuiltinUpdateReq
		if !bindJSON(c, &req) {
			return
		}
		if err := clashrender.ValidateTemplateYAML(req.Content); err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
			return
		}
		if err := a.db.Save(&model.Setting{Key: clashBuiltinMetaOverrideKey, Value: req.Content}).Error; err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
			return
		}
		c.JSON(http.StatusOK, ClashBuiltinTemplate{
			ID:         clashBuiltinMetaDefaultID,
			Name:       clashBuiltinMetaDefaultName,
			Content:    req.Content,
			IsModified: true,
		})
		return
	}

	id, ok := uintParam(c, "id")
	if !ok {
		return
	}
	var tpl model.ClashTemplate
	if err := a.db.First(&tpl, id).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			c.JSON(http.StatusNotFound, gin.H{"error": "模板不存在"})
			return
		}
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}

	var req clashTemplateReq
	if !bindJSON(c, &req) {
		return
	}
	name, remark, err := validateTemplateInput(req.Name, req.Content, req.Remark)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	tpl.Name = name
	tpl.Content = req.Content
	tpl.Remark = remark
	if err := a.db.Save(&tpl).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, tpl)
}

func (a *App) deleteClashTemplate(c *gin.Context) {
	if strings.TrimSpace(c.Param("id")) == clashBuiltinMetaDefaultID {
		c.JSON(http.StatusBadRequest, gin.H{"error": "内置模板不可删除"})
		return
	}
	id, ok := uintParam(c, "id")
	if !ok {
		return
	}
	res := a.db.Delete(&model.ClashTemplate{}, id)
	if res.Error != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": res.Error.Error()})
		return
	}
	if res.RowsAffected == 0 {
		c.JSON(http.StatusNotFound, gin.H{"error": "模板不存在"})
		return
	}
	c.JSON(http.StatusOK, gin.H{"ok": true})
}

func (a *App) resetClashTemplate(c *gin.Context) {
	if strings.TrimSpace(c.Param("id")) != clashBuiltinMetaDefaultID {
		c.JSON(http.StatusBadRequest, gin.H{"error": "仅内置模板支持恢复默认"})
		return
	}
	if err := a.db.Where("key = ?", clashBuiltinMetaOverrideKey).Delete(&model.Setting{}).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, ClashBuiltinTemplate{
		ID:         clashBuiltinMetaDefaultID,
		Name:       clashBuiltinMetaDefaultName,
		Content:    clashrender.DefaultMetaTemplate(),
		IsModified: false,
	})
}

func (a *App) getClashDefaultConfig(c *gin.Context) {
	cfg, err := a.loadDefaultClashConfig()
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, cfg)
}

func (a *App) updateClashDefaultConfig(c *gin.Context) {
	var req ClashConfig
	if !bindJSON(c, &req) {
		return
	}
	cfg, err := validateClashConfigShape(req, true)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	if cfg.TemplateMode == clashTemplateModeCustom {
		if err := a.validateCustomTemplateExists(cfg.TemplateID); err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
			return
		}
	}
	raw, err := json.Marshal(cfg)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	if err := a.db.Save(&model.Setting{Key: clashDefaultConfigKey, Value: string(raw)}).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, cfg)
}

func (a *App) getUserClashConfig(c *gin.Context) {
	id, ok := uintParam(c, "id")
	if !ok {
		return
	}
	var user model.User
	if err := a.db.First(&user, id).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			c.JSON(http.StatusNotFound, gin.H{"error": "用户不存在"})
			return
		}
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	resp, err := a.buildUserClashConfigResponse(&user)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, resp)
}

func (a *App) updateUserClashConfig(c *gin.Context) {
	id, ok := uintParam(c, "id")
	if !ok {
		return
	}
	var user model.User
	if err := a.db.First(&user, id).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			c.JSON(http.StatusNotFound, gin.H{"error": "用户不存在"})
			return
		}
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}

	var req userClashConfigReq
	if !bindJSON(c, &req) {
		return
	}
	mode := strings.ToLower(strings.TrimSpace(req.Mode))
	if mode == "" {
		mode = clashUserModeInherit
	}
	if mode != clashUserModeInherit && mode != clashUserModeCustom {
		c.JSON(http.StatusBadRequest, gin.H{"error": "mode 仅支持 inherit / custom"})
		return
	}

	var normCfg ClashConfig
	if mode == clashUserModeCustom {
		validated, err := validateClashConfigShape(req.Config, true)
		if err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
			return
		}
		if validated.TemplateMode == clashTemplateModeCustom {
			if err := a.validateCustomTemplateExists(validated.TemplateID); err != nil {
				c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
				return
			}
		}
		normCfg = validated
	} else {
		normCfg = normalizeClashConfig(req.Config)
	}

	stored := storedUserClashConfig{
		Mode:   mode,
		Config: normCfg,
	}
	raw, err := json.Marshal(stored)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	if err := a.db.Model(&user).Update("clash_config", model.JSONText(raw)).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	user.ClashConfig = model.JSONText(raw)

	resp, err := a.buildUserClashConfigResponse(&user)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, resp)
}

func (a *App) previewClashConfig(c *gin.Context) {
	var req clashPreviewReq
	if !bindJSON(c, &req) {
		return
	}
	if req.UserID == 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "user_id 不能为空"})
		return
	}
	var user model.User
	if err := a.db.First(&user, req.UserID).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			c.JSON(http.StatusNotFound, gin.H{"error": "用户不存在"})
			return
		}
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}

	var effective ClashConfig
	if req.Config == nil {
		effective = a.resolveUserEffectiveClashConfig(&user)
	} else {
		mode := strings.ToLower(strings.TrimSpace(req.Config.Mode))
		switch mode {
		case clashUserModeInherit:
			cfg, err := a.loadDefaultClashConfig()
			if err != nil {
				c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
				return
			}
			effective = cfg
		case clashUserModeCustom:
			validated, err := validateClashConfigShape(req.Config.Config, false)
			if err != nil {
				c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
				return
			}
			effective = validated
		default:
			c.JSON(http.StatusBadRequest, gin.H{"error": "config.mode 仅支持 inherit / custom"})
			return
		}
	}

	// Ensure the resolved config itself passes structural validation before rendering.
	validatedEffective, err := validateClashConfigShape(effective, false)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	templateYAML, err := a.resolveTemplateYAMLStrict(validatedEffective)
	if err != nil {
		c.JSON(http.StatusUnprocessableEntity, gin.H{"error": err.Error()})
		return
	}

	nodes, err := a.gatherNodesWithError(&user)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	proxies, _ := clashProxies(nodes)

	result, err := clashrender.Render(clashrender.RenderInput{
		Proxies:      proxies,
		TemplateYAML: templateYAML,
		Routing:      validatedEffective.Routing,
		OverrideYAML: validatedEffective.OverrideYAML,
		Options:      validatedEffective.Options,
	})
	if err != nil {
		c.JSON(http.StatusUnprocessableEntity, gin.H{"error": err.Error()})
		return
	}

	warnings := result.Warnings
	if warnings == nil {
		warnings = []string{}
	}
	c.JSON(http.StatusOK, clashPreviewResponse{
		YAML:              result.YAML,
		ProxyCount:        result.Stats.ProxyCount,
		CountryGroupCount: result.Stats.CountryGroupCount,
		Warnings:          warnings,
	})
}
