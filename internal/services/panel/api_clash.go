package panel

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/gin-gonic/gin"
	"gorm.io/gorm"

	"github.com/tokinx/singbox-panel/internal/domain/clashrender"
	"github.com/tokinx/singbox-panel/internal/domain/model"
)

const (
	legacyClashBuiltinMetaOverrideKey = "clash_builtin_meta_override"
	legacyClashDefaultConfigKey       = "clash_default_config"
)

// ClashProfileSettings holds the subscription-level options, structured routing,
// and YAML overrides stored inside ClashProfile.Config.
type ClashProfileSettings struct {
	Options      clashrender.Options `json:"options"`
	Routing      clashrender.Routing `json:"routing"`
	OverrideYAML string              `json:"override_yaml"`
}

// ClashProfileDTO is the API representation of a unified Clash.Meta configuration profile.
type ClashProfileDTO struct {
	ID           uint                `json:"id"`
	Name         string              `json:"name"`
	Remark       string              `json:"remark"`
	TemplateYAML string              `json:"template_yaml"`
	Options      clashrender.Options `json:"options"`
	Routing      clashrender.Routing `json:"routing"`
	OverrideYAML string              `json:"override_yaml"`
	CreatedAt    time.Time           `json:"created_at"`
	UpdatedAt    time.Time           `json:"updated_at"`
}

type clashProfileReq struct {
	Name         string              `json:"name"`
	Remark       string              `json:"remark"`
	TemplateYAML string              `json:"template_yaml"`
	Options      clashrender.Options `json:"options"`
	Routing      clashrender.Routing `json:"routing"`
	OverrideYAML string              `json:"override_yaml"`
}

type clashPreviewReq struct {
	UserID    uint             `json:"user_id"`
	ProfileID uint             `json:"profile_id"`
	Profile   *clashProfileReq `json:"profile"`
}

type clashPreviewResponse struct {
	YAML              string   `json:"yaml"`
	ProxyCount        int      `json:"proxy_count"`
	CountryGroupCount int      `json:"country_group_count"`
	Warnings          []string `json:"warnings"`
}

func defaultClashProfileSettings() ClashProfileSettings {
	return ClashProfileSettings{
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

func normalizeClashProfileSettings(settings ClashProfileSettings) ClashProfileSettings {
	groupMode := strings.ToLower(strings.TrimSpace(settings.Options.CountryGroupMode))
	if groupMode == "" {
		groupMode = string(clashrender.CountryGroupSelect)
	}

	providers := make([]clashrender.RuleProvider, 0, len(settings.Routing.RuleProviders))
	for _, p := range settings.Routing.RuleProviders {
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

	rules := make([]clashrender.CustomRule, 0, len(settings.Routing.Rules))
	for _, r := range settings.Routing.Rules {
		enabled := r.IsEnabled()
		rules = append(rules, clashrender.CustomRule{
			Enabled: &enabled,
			Value:   strings.TrimSpace(r.Value),
			Prepend: r.Prepend,
		})
	}

	return ClashProfileSettings{
		Options: clashrender.Options{
			NodeList:         settings.Options.NodeList,
			CountryGroupMode: groupMode,
			AutoFlag:         settings.Options.AutoFlag,
			IPv4Prefer:       settings.Options.IPv4Prefer,
		},
		Routing: clashrender.Routing{
			RuleProviders: providers,
			Rules:         rules,
		},
		OverrideYAML: settings.OverrideYAML,
	}
}

func clashProfileToDTO(row model.ClashProfile) ClashProfileDTO {
	settings := defaultClashProfileSettings()
	if len(row.Config) > 0 && string(row.Config) != "null" {
		var parsed ClashProfileSettings
		if err := json.Unmarshal(row.Config, &parsed); err == nil {
			settings = normalizeClashProfileSettings(parsed)
		}
	}
	templateYAML := row.TemplateYAML
	if strings.TrimSpace(templateYAML) == "" {
		templateYAML = clashrender.DefaultMetaTemplate()
	}
	return ClashProfileDTO{
		ID:           row.ID,
		Name:         row.Name,
		Remark:       row.Remark,
		TemplateYAML: templateYAML,
		Options:      settings.Options,
		Routing:      settings.Routing,
		OverrideYAML: settings.OverrideYAML,
		CreatedAt:    row.CreatedAt,
		UpdatedAt:    row.UpdatedAt,
	}
}

func validateClashProfileSettings(settings ClashProfileSettings, validateOverrideSyntax bool) (ClashProfileSettings, error) {
	norm := normalizeClashProfileSettings(settings)

	for _, p := range norm.Routing.RuleProviders {
		switch p.Behavior {
		case "domain", "ipcidr", "classical":
		default:
			return ClashProfileSettings{}, fmt.Errorf("rule provider behavior 仅支持 domain / ipcidr / classical")
		}
	}

	renderIn := clashrender.RenderInput{
		Options:      norm.Options,
		Routing:      norm.Routing,
		OverrideYAML: norm.OverrideYAML,
	}
	if err := renderIn.Validate(); err != nil {
		return ClashProfileSettings{}, err
	}
	if validateOverrideSyntax {
		if err := clashrender.ValidateOverrideYAML(norm.OverrideYAML); err != nil {
			return ClashProfileSettings{}, err
		}
	}
	return norm, nil
}

func validateClashProfileInput(req clashProfileReq, requireName bool, validateYAML bool) (string, string, string, ClashProfileSettings, error) {
	name := strings.TrimSpace(req.Name)
	remark := strings.TrimSpace(req.Remark)
	if requireName && name == "" {
		return "", "", "", ClashProfileSettings{}, fmt.Errorf("配置名称不能为空")
	}
	if utf8.RuneCountInString(name) > 128 {
		return "", "", "", ClashProfileSettings{}, fmt.Errorf("配置名称长度不能超过 128 个字符")
	}
	if utf8.RuneCountInString(remark) > 255 {
		return "", "", "", ClashProfileSettings{}, fmt.Errorf("配置备注长度不能超过 255 个字符")
	}

	tplYAML := req.TemplateYAML
	if validateYAML {
		if err := clashrender.ValidateTemplateYAML(tplYAML); err != nil {
			return "", "", "", ClashProfileSettings{}, err
		}
	}

	settings, err := validateClashProfileSettings(ClashProfileSettings{
		Options:      req.Options,
		Routing:      req.Routing,
		OverrideYAML: req.OverrideYAML,
	}, validateYAML)
	if err != nil {
		return "", "", "", ClashProfileSettings{}, err
	}

	return name, remark, tplYAML, settings, nil
}

// migrateClashProfiles creates clash_profiles and converts any v1.1.0
// clash_default_config / clash_builtin_meta_override / clash_templates into unified profiles.
func migrateClashProfiles(tx *gorm.DB) error {
	if err := tx.AutoMigrate(&model.ClashProfile{}); err != nil {
		return err
	}
	var existingCount int64
	if err := tx.Model(&model.ClashProfile{}).Count(&existingCount).Error; err != nil {
		return err
	}
	if existingCount > 0 {
		return nil
	}

	var defaultSetting model.Setting
	hasDefault := tx.Where("key = ?", legacyClashDefaultConfigKey).Limit(1).Find(&defaultSetting).RowsAffected > 0 &&
		strings.TrimSpace(defaultSetting.Value) != ""

	var overrideSetting model.Setting
	hasBuiltinOverride := tx.Where("key = ?", legacyClashBuiltinMetaOverrideKey).Limit(1).Find(&overrideSetting).RowsAffected > 0 &&
		strings.TrimSpace(overrideSetting.Value) != ""

	var templates []model.ClashTemplate
	if tx.Migrator().HasTable(&model.ClashTemplate{}) {
		if err := tx.Order("id ASC").Find(&templates).Error; err != nil {
			return err
		}
	}

	if !hasDefault && !hasBuiltinOverride && len(templates) == 0 {
		return nil
	}

	templateByID := make(map[string]model.ClashTemplate, len(templates))
	for _, tpl := range templates {
		templateByID[strconv.FormatUint(uint64(tpl.ID), 10)] = tpl
	}

	var migratedTemplateID uint
	if hasDefault {
		var legacy struct {
			TemplateMode string              `json:"template_mode"`
			TemplateID   string              `json:"template_id"`
			Options      clashrender.Options `json:"options"`
			Routing      clashrender.Routing `json:"routing"`
			OverrideYAML string              `json:"override_yaml"`
		}
		if err := json.Unmarshal([]byte(defaultSetting.Value), &legacy); err == nil {
			profileName := "默认配置"
			profileRemark := ""
			tplYAML := clashrender.DefaultMetaTemplate()
			if strings.EqualFold(strings.TrimSpace(legacy.TemplateMode), "custom") {
				if matched, ok := templateByID[strings.TrimSpace(legacy.TemplateID)]; ok {
					migratedTemplateID = matched.ID
					if strings.TrimSpace(matched.Name) != "" {
						profileName = matched.Name
					}
					profileRemark = matched.Remark
					if strings.TrimSpace(matched.Content) != "" {
						tplYAML = matched.Content
					}
				}
			} else if hasBuiltinOverride {
				tplYAML = overrideSetting.Value
			}

			settings := normalizeClashProfileSettings(ClashProfileSettings{
				Options:      legacy.Options,
				Routing:      legacy.Routing,
				OverrideYAML: legacy.OverrideYAML,
			})
			rawCfg, err := json.Marshal(settings)
			if err != nil {
				return err
			}
			row := model.ClashProfile{
				Name:         profileName,
				Remark:       profileRemark,
				TemplateYAML: tplYAML,
				Config:       model.JSONText(rawCfg),
			}
			if err := tx.Create(&row).Error; err != nil {
				return err
			}
		}
	} else if hasBuiltinOverride {
		rawCfg, err := json.Marshal(defaultClashProfileSettings())
		if err != nil {
			return err
		}
		row := model.ClashProfile{
			Name:         "默认配置",
			TemplateYAML: overrideSetting.Value,
			Config:       model.JSONText(rawCfg),
		}
		if err := tx.Create(&row).Error; err != nil {
			return err
		}
	}

	defaultCfgBytes, err := json.Marshal(defaultClashProfileSettings())
	if err != nil {
		return err
	}
	for _, tpl := range templates {
		if tpl.ID == migratedTemplateID {
			continue
		}
		content := tpl.Content
		if strings.TrimSpace(content) == "" {
			content = clashrender.DefaultMetaTemplate()
		}
		row := model.ClashProfile{
			Name:         tpl.Name,
			Remark:       tpl.Remark,
			TemplateYAML: content,
			Config:       model.JSONText(defaultCfgBytes),
		}
		if err := tx.Create(&row).Error; err != nil {
			return err
		}
	}

	return nil
}

func (a *App) listClashProfiles(c *gin.Context) {
	var rows []model.ClashProfile
	if err := a.db.Order("id ASC").Find(&rows).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	profiles := make([]ClashProfileDTO, 0, len(rows))
	for _, row := range rows {
		profiles = append(profiles, clashProfileToDTO(row))
	}
	c.JSON(http.StatusOK, gin.H{
		"profiles":              profiles,
		"default_template_yaml": clashrender.DefaultMetaTemplate(),
	})
}

func (a *App) getClashProfile(c *gin.Context) {
	id, ok := uintParam(c, "id")
	if !ok {
		return
	}
	var row model.ClashProfile
	if err := a.db.First(&row, id).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			c.JSON(http.StatusNotFound, gin.H{"error": "配置不存在"})
			return
		}
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, clashProfileToDTO(row))
}

func (a *App) createClashProfile(c *gin.Context) {
	var req clashProfileReq
	if !bindJSON(c, &req) {
		return
	}
	name, remark, tplYAML, settings, err := validateClashProfileInput(req, true, true)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	rawCfg, err := json.Marshal(settings)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	row := model.ClashProfile{
		Name:         name,
		Remark:       remark,
		TemplateYAML: tplYAML,
		Config:       model.JSONText(rawCfg),
	}
	if err := a.db.Create(&row).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusCreated, clashProfileToDTO(row))
}

func (a *App) updateClashProfile(c *gin.Context) {
	id, ok := uintParam(c, "id")
	if !ok {
		return
	}
	var row model.ClashProfile
	if err := a.db.First(&row, id).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			c.JSON(http.StatusNotFound, gin.H{"error": "配置不存在"})
			return
		}
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}

	var req clashProfileReq
	if !bindJSON(c, &req) {
		return
	}
	name, remark, tplYAML, settings, err := validateClashProfileInput(req, true, true)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	rawCfg, err := json.Marshal(settings)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	row.Name = name
	row.Remark = remark
	row.TemplateYAML = tplYAML
	row.Config = model.JSONText(rawCfg)
	if err := a.db.Save(&row).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, clashProfileToDTO(row))
}

func (a *App) deleteClashProfile(c *gin.Context) {
	id, ok := uintParam(c, "id")
	if !ok {
		return
	}
	res := a.db.Delete(&model.ClashProfile{}, id)
	if res.Error != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": res.Error.Error()})
		return
	}
	if res.RowsAffected == 0 {
		c.JSON(http.StatusNotFound, gin.H{"error": "配置不存在"})
		return
	}
	c.JSON(http.StatusOK, gin.H{"ok": true})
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

	var renderIn clashrender.RenderInput
	switch {
	case req.Profile != nil:
		_, _, tplYAML, settings, err := validateClashProfileInput(*req.Profile, false, false)
		if err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
			return
		}
		if strings.TrimSpace(tplYAML) == "" && !settings.Options.NodeList {
			c.JSON(http.StatusUnprocessableEntity, gin.H{"error": "模板 YAML 不能为空"})
			return
		}
		renderIn = clashrender.RenderInput{
			TemplateYAML: tplYAML,
			Routing:      settings.Routing,
			OverrideYAML: settings.OverrideYAML,
			Options:      settings.Options,
		}
	case req.ProfileID > 0:
		var row model.ClashProfile
		if err := a.db.First(&row, req.ProfileID).Error; err != nil {
			if errors.Is(err, gorm.ErrRecordNotFound) {
				c.JSON(http.StatusNotFound, gin.H{"error": "配置不存在"})
				return
			}
			c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
			return
		}
		dto := clashProfileToDTO(row)
		renderIn = clashrender.RenderInput{
			TemplateYAML: dto.TemplateYAML,
			Routing:      dto.Routing,
			OverrideYAML: dto.OverrideYAML,
			Options:      dto.Options,
		}
	default:
		renderIn = clashrender.RenderInput{
			Options: clashrender.Options{
				NodeList: true,
			},
		}
	}

	nodes, err := a.gatherNodesWithError(&user)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	proxies, _ := clashProxies(nodes)
	renderIn.Proxies = proxies

	result, err := clashrender.Render(renderIn)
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
