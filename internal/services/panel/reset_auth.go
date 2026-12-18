package panel

import (
	"errors"
	"fmt"
	"log"
	"os"

	"golang.org/x/term"
	"gorm.io/gorm"

	"github.com/tokinx/singbox-panel/internal/config"
	"github.com/tokinx/singbox-panel/internal/domain/model"
)

// ResetAdminAuth is interactive only. Never seed a missing database or run
// migrations while recovering access to an existing installation.
func ResetAdminAuth(cfg config.PanelConfig) error {
	if err := cfg.Database.Validate(); err != nil {
		return err
	}
	path := sqliteFilePath(cfg.Database.DSN)
	if path == "" {
		return errors.New("重置管理员认证需要 SQLite 数据库文件")
	}
	fd := int(os.Stdin.Fd())
	if !term.IsTerminal(fd) {
		return errors.New("请在交互式终端中执行")
	}
	if _, err := os.Stat(path); err != nil {
		return err
	}
	if _, err := os.Stat(path + restoreMarkerSuffix); !os.IsNotExist(err) {
		return errors.New("请先完成备份恢复")
	}
	db, err := openPanelDB(cfg, false)
	if err != nil {
		return err
	}
	pool, err := db.DB()
	if err != nil {
		return err
	}
	defer pool.Close()
	u, err := singleAdmin(db)
	if err != nil {
		return err
	}
	fmt.Printf("管理员 %q：将清除全部通行密钥、注销所有会话并重置密码。输入 RESET 确认：", u.Email)
	var confirm string
	if _, err := fmt.Scanln(&confirm); err != nil || confirm != "RESET" {
		return errors.New("已取消")
	}
	fmt.Print("新密码：")
	first, err := term.ReadPassword(fd)
	fmt.Println()
	if err != nil {
		return err
	}
	fmt.Print("再次输入新密码：")
	second, err := term.ReadPassword(fd)
	fmt.Println()
	if err != nil {
		return err
	}
	if string(first) != string(second) {
		return errors.New("两次输入不一致")
	}
	if err := resetAdminPassword(db, u, string(first)); err != nil {
		return err
	}
	log.Printf("管理员 %d 已清除通行密钥、注销所有会话并恢复密码登录", u.ID)
	return nil
}

func resetAdminPassword(db *gorm.DB, u model.User, password string) error {
	if err := validateNewPassword(password); err != nil {
		return err
	}
	hash, err := hashPassword(password)
	if err != nil {
		return err
	}
	result := db.Model(&model.User{}).Where("id = ? AND role = ? AND token_version = ?", u.ID, model.RoleAdmin, u.TokenVersion).
		UpdateColumns(map[string]any{"password": hash, "passkeys": "", "token_version": gorm.Expr("token_version + 1")})
	if result.Error != nil {
		return result.Error
	}
	if result.RowsAffected != 1 {
		return errPasswordChangedConcurrently
	}
	return nil
}
