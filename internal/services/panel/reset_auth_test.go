package panel

import (
	"testing"

	"github.com/tokinx/singbox-panel/internal/domain/model"
)

func TestPasskeyRecoveryAndRestore(t *testing.T) {
	db, staged := testDB(t), testDB(t)
	live := model.User{Role: model.RoleAdmin, Email: "admin", Password: "current", Passkeys: "current-keys", TokenVersion: 4, Enabled: true, SubToken: "sub", ProxyToken: "proxy"}
	mustCreate(t, db, &live)
	mustCreate(t, staged, &model.User{Role: model.RoleAdmin, Email: "archive", Password: "old", Enabled: true})
	if ok, err := preservePasskeyAuth(db, staged); err != nil || !ok {
		t.Fatal(err)
	}
	restored, err := singleAdmin(staged)
	if err != nil || restored.Passkeys != live.Passkeys || restored.Password != live.Password || restored.TokenVersion <= live.TokenVersion {
		t.Fatal("restore downgraded authentication")
	}
	if err := resetAdminPassword(db, live, ""); err == nil {
		t.Fatal("accepted empty password")
	}
	if err := resetAdminPassword(db, live, "recovered"); err != nil {
		t.Fatal(err)
	}
	if err := saveKeys(db, &live, keySet{}, true); err == nil {
		t.Fatal("stale write after recovery")
	}
	u, err := singleAdmin(db)
	if err != nil || u.Passkeys != "" || !checkPassword(u.Password, "recovered") || u.TokenVersion != 5 || u.ProxyToken != "proxy" || u.SubToken != "sub" {
		t.Fatal("reset did not preserve business credentials")
	}
	if ok, err := preservePasskeyAuth(db, staged); err != nil || !ok {
		t.Fatal(err)
	}
	if v, err := singleAdmin(staged); err != nil || v.Passkeys != "" || v.Password != u.Password {
		t.Fatal("backup resurrected revoked keys")
	}
}
