package region

import (
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"

	"golang.org/x/text/unicode/norm"
)

// OtherCountryName is the fallback region name when no country can be detected.
const OtherCountryName = "其他地区"

// Country describes a supported country/region definition and its matching aliases.
type Country struct {
	Name       string
	Code       string
	ExtraCodes []string
	Flag       string
	Aliases    []string
}

var countryDefinitions = []Country{
	{Name: "香港", Code: "hk", Aliases: []string{"香港", "hong kong", "hkt"}},
	{Name: "台湾", Code: "tw", Flag: "🇨🇳", Aliases: []string{"台湾", "台灣", "臺灣", "taiwan"}},
	{Name: "澳门", Code: "mo", Aliases: []string{"澳门", "澳門", "macau", "macao"}},
	{Name: "中国大陆", Code: "cn", Aliases: []string{"中国大陆", "中國大陸", "大陆", "中国", "中國", "mainland china", "china", "prc"}},
	{Name: "新加坡", Code: "sg", Aliases: []string{"新加坡", "singapore"}},
	{Name: "日本", Code: "jp", Aliases: []string{"日本", "japan", "tokyo"}},
	{Name: "朝鲜", Code: "kp", Aliases: []string{"朝鲜", "北韩", "north korea"}},
	{Name: "韩国", Code: "kr", Aliases: []string{"韩国", "韓國", "南韩", "首尔", "首爾", "korea", "south korea", "seoul"}},
	{Name: "蒙古", Code: "mn", Aliases: []string{"蒙古", "mongolia"}},
	{Name: "马来西亚", Code: "my", Aliases: []string{"马来西亚", "馬來西亞", "malaysia"}},
	{Name: "泰国", Code: "th", Aliases: []string{"泰国", "泰國", "thailand"}},
	{Name: "菲律宾", Code: "ph", Aliases: []string{"菲律宾", "菲律賓", "philippines"}},
	{Name: "越南", Code: "vn", Aliases: []string{"越南", "vietnam"}},
	{Name: "印尼", Code: "id", Aliases: []string{"印尼", "印度尼西亚", "indonesia"}},
	{Name: "柬埔寨", Code: "kh", Aliases: []string{"柬埔寨", "cambodia"}},
	{Name: "老挝", Code: "la", Aliases: []string{"老挝", "寮国", "laos"}},
	{Name: "缅甸", Code: "mm", Aliases: []string{"缅甸", "緬甸", "myanmar", "burma"}},
	{Name: "文莱", Code: "bn", Aliases: []string{"文莱", "汶萊", "brunei"}},
	{Name: "印度", Code: "in", Aliases: []string{"印度", "india"}},
	{Name: "巴基斯坦", Code: "pk", Aliases: []string{"巴基斯坦", "pakistan"}},
	{Name: "孟加拉国", Code: "bd", Aliases: []string{"孟加拉国", "孟加拉", "bangladesh"}},
	{Name: "斯里兰卡", Code: "lk", Aliases: []string{"斯里兰卡", "sri lanka"}},
	{Name: "尼泊尔", Code: "np", Aliases: []string{"尼泊尔", "nepal"}},
	{Name: "哈萨克斯坦", Code: "kz", Aliases: []string{"哈萨克斯坦", "kazakhstan"}},
	{Name: "乌兹别克斯坦", Code: "uz", Aliases: []string{"乌兹别克斯坦", "uzbekistan"}},
	{Name: "吉尔吉斯斯坦", Code: "kg", Aliases: []string{"吉尔吉斯斯坦", "kyrgyzstan"}},
	{Name: "塔吉克斯坦", Code: "tj", Aliases: []string{"塔吉克斯坦", "tajikistan"}},
	{Name: "土库曼斯坦", Code: "tm", Aliases: []string{"土库曼斯坦", "turkmenistan"}},
	{Name: "阿富汗", Code: "af", Aliases: []string{"阿富汗", "afghanistan"}},
	{Name: "伊朗", Code: "ir", Aliases: []string{"伊朗", "iran", "tehran"}},
	{Name: "伊拉克", Code: "iq", Aliases: []string{"伊拉克", "iraq"}},
	{Name: "以色列", Code: "il", Aliases: []string{"以色列", "israel", "tel aviv"}},
	{Name: "约旦", Code: "jo", Aliases: []string{"约旦", "jordan"}},
	{Name: "黎巴嫩", Code: "lb", Aliases: []string{"黎巴嫩", "lebanon"}},
	{Name: "沙特阿拉伯", Code: "sa", Aliases: []string{"沙特阿拉伯", "沙特", "saudi arabia"}},
	{Name: "阿联酋", Code: "ae", Aliases: []string{"阿联酋", "阿拉伯联合酋长国", "uae", "united arab emirates"}},
	{Name: "卡塔尔", Code: "qa", Aliases: []string{"卡塔尔", "qatar"}},
	{Name: "科威特", Code: "kw", Aliases: []string{"科威特", "kuwait"}},
	{Name: "巴林", Code: "bh", Aliases: []string{"巴林", "bahrain"}},
	{Name: "阿曼", Code: "om", Aliases: []string{"阿曼", "oman"}},
	{Name: "土耳其", Code: "tr", Aliases: []string{"土耳其", "turkey", "turkiye"}},
	{Name: "格鲁吉亚", Code: "ge", Aliases: []string{"格鲁吉亚", "格魯吉亞", "georgia", "tbilisi"}},
	{Name: "亚美尼亚", Code: "am", Aliases: []string{"亚美尼亚", "armenia"}},
	{Name: "阿塞拜疆", Code: "az", Aliases: []string{"阿塞拜疆", "azerbaijan"}},
	{Name: "英国", Code: "gb", ExtraCodes: []string{"uk"}, Aliases: []string{"英国", "英國", "英格兰", "伦敦", "倫敦", "britain", "great britain", "united kingdom", "england", "london"}},
	{Name: "德国", Code: "de", Aliases: []string{"德国", "德國", "germany"}},
	{Name: "法国", Code: "fr", Aliases: []string{"法国", "法國", "france"}},
	{Name: "荷兰", Code: "nl", Aliases: []string{"荷兰", "荷蘭", "netherlands", "holland", "amsterdam"}},
	{Name: "比利时", Code: "be", Aliases: []string{"比利时", "比利時", "belgium"}},
	{Name: "卢森堡", Code: "lu", Aliases: []string{"卢森堡", "盧森堡", "luxembourg"}},
	{Name: "爱尔兰", Code: "ie", Aliases: []string{"爱尔兰", "愛爾蘭", "ireland", "dublin"}},
	{Name: "意大利", Code: "it", Aliases: []string{"意大利", "義大利", "italy", "milan"}},
	{Name: "西班牙", Code: "es", Aliases: []string{"西班牙", "spain"}},
	{Name: "葡萄牙", Code: "pt", Aliases: []string{"葡萄牙", "portugal"}},
	{Name: "奥地利", Code: "at", Aliases: []string{"奥地利", "奧地利", "austria", "vienna"}},
	{Name: "瑞士", Code: "ch", Aliases: []string{"瑞士", "switzerland", "zurich"}},
	{Name: "波兰", Code: "pl", Aliases: []string{"波兰", "波蘭", "poland", "warsaw"}},
	{Name: "捷克", Code: "cz", Aliases: []string{"捷克", "czechia", "czech republic"}},
	{Name: "斯洛伐克", Code: "sk", Aliases: []string{"斯洛伐克", "slovakia"}},
	{Name: "匈牙利", Code: "hu", Aliases: []string{"匈牙利", "hungary", "budapest"}},
	{Name: "罗马尼亚", Code: "ro", Aliases: []string{"罗马尼亚", "羅馬尼亞", "romania", "bucharest"}},
	{Name: "保加利亚", Code: "bg", Aliases: []string{"保加利亚", "bulgaria"}},
	{Name: "希腊", Code: "gr", Aliases: []string{"希腊", "希臘", "greece"}},
	{Name: "克罗地亚", Code: "hr", Aliases: []string{"克罗地亚", "croatia"}},
	{Name: "斯洛文尼亚", Code: "si", Aliases: []string{"斯洛文尼亚", "slovenia"}},
	{Name: "塞尔维亚", Code: "rs", Aliases: []string{"塞尔维亚", "serbia"}},
	{Name: "波黑", Code: "ba", Aliases: []string{"波黑", "波斯尼亚和黑塞哥维那", "bosnia", "bosnia and herzegovina"}},
	{Name: "黑山", Code: "me", Aliases: []string{"黑山", "montenegro"}},
	{Name: "北马其顿", Code: "mk", Aliases: []string{"北马其顿", "north macedonia"}},
	{Name: "阿尔巴尼亚", Code: "al", Aliases: []string{"阿尔巴尼亚", "albania"}},
	{Name: "丹麦", Code: "dk", Aliases: []string{"丹麦", "丹麥", "denmark"}},
	{Name: "挪威", Code: "no", Aliases: []string{"挪威", "norway"}},
	{Name: "瑞典", Code: "se", Aliases: []string{"瑞典", "sweden", "stockholm"}},
	{Name: "芬兰", Code: "fi", Aliases: []string{"芬兰", "芬蘭", "finland", "helsinki"}},
	{Name: "冰岛", Code: "is", Aliases: []string{"冰岛", "冰島", "iceland"}},
	{Name: "爱沙尼亚", Code: "ee", Aliases: []string{"爱沙尼亚", "estonia"}},
	{Name: "拉脱维亚", Code: "lv", Aliases: []string{"拉脱维亚", "拉脫維亞", "latvia", "riga"}},
	{Name: "立陶宛", Code: "lt", Aliases: []string{"立陶宛", "lithuania"}},
	{Name: "乌克兰", Code: "ua", Aliases: []string{"乌克兰", "烏克蘭", "ukraine", "kyiv", "kiev"}},
	{Name: "摩尔多瓦", Code: "md", Aliases: []string{"摩尔多瓦", "moldova"}},
	{Name: "白俄罗斯", Code: "by", Aliases: []string{"白俄罗斯", "白俄羅斯", "belarus"}},
	{Name: "塞浦路斯", Code: "cy", Aliases: []string{"塞浦路斯", "cyprus"}},
	{Name: "马耳他", Code: "mt", Aliases: []string{"马耳他", "malta"}},
	{Name: "俄罗斯", Code: "ru", Aliases: []string{"俄罗斯", "俄羅斯", "russia", "moscow", "st petersburg"}},
	{Name: "美国", Code: "us", Aliases: []string{"美国", "美國", "united states", "usa", "los angeles"}},
	{Name: "加拿大", Code: "ca", Aliases: []string{"加拿大", "canada"}},
	{Name: "墨西哥", Code: "mx", Aliases: []string{"墨西哥", "mexico"}},
	{Name: "巴西", Code: "br", Aliases: []string{"巴西", "brazil"}},
	{Name: "阿根廷", Code: "ar", Aliases: []string{"阿根廷", "argentina"}},
	{Name: "智利", Code: "cl", Aliases: []string{"智利", "chile"}},
	{Name: "哥伦比亚", Code: "co", Aliases: []string{"哥伦比亚", "colombia"}},
	{Name: "秘鲁", Code: "pe", Aliases: []string{"秘鲁", "秘魯", "peru"}},
	{Name: "厄瓜多尔", Code: "ec", Aliases: []string{"厄瓜多尔", "厄瓜多爾", "ecuador", "quito"}},
	{Name: "玻利维亚", Code: "bo", Aliases: []string{"玻利维亚", "bolivia"}},
	{Name: "巴拉圭", Code: "py", Aliases: []string{"巴拉圭", "paraguay"}},
	{Name: "乌拉圭", Code: "uy", Aliases: []string{"乌拉圭", "uruguay"}},
	{Name: "委内瑞拉", Code: "ve", Aliases: []string{"委内瑞拉", "venezuela"}},
	{Name: "哥斯达黎加", Code: "cr", Aliases: []string{"哥斯达黎加", "costa rica"}},
	{Name: "巴拿马", Code: "pa", Aliases: []string{"巴拿马", "panama"}},
	{Name: "危地马拉", Code: "gt", Aliases: []string{"危地马拉", "guatemala"}},
	{Name: "多米尼加", Code: "do", Aliases: []string{"多米尼加", "dominican republic"}},
	{Name: "牙买加", Code: "jm", Aliases: []string{"牙买加", "jamaica"}},
	{Name: "特立尼达和多巴哥", Code: "tt", Aliases: []string{"特立尼达和多巴哥", "trinidad and tobago"}},
	{Name: "澳大利亚", Code: "au", Aliases: []string{"澳大利亚", "澳洲", "australia"}},
	{Name: "新西兰", Code: "nz", Aliases: []string{"新西兰", "紐西蘭", "new zealand"}},
	{Name: "斐济", Code: "fj", Aliases: []string{"斐济", "fiji"}},
	{Name: "巴布亚新几内亚", Code: "pg", Aliases: []string{"巴布亚新几内亚", "papua new guinea"}},
	{Name: "南非", Code: "za", Aliases: []string{"南非", "south africa"}},
	{Name: "埃及", Code: "eg", Aliases: []string{"埃及", "egypt"}},
	{Name: "摩洛哥", Code: "ma", Aliases: []string{"摩洛哥", "morocco"}},
	{Name: "尼日利亚", Code: "ng", Aliases: []string{"尼日利亚", "nigeria"}},
	{Name: "肯尼亚", Code: "ke", Aliases: []string{"肯尼亚", "kenya"}},
	{Name: "坦桑尼亚", Code: "tz", Aliases: []string{"坦桑尼亚", "tanzania"}},
	{Name: "乌干达", Code: "ug", Aliases: []string{"乌干达", "uganda"}},
	{Name: "加纳", Code: "gh", Aliases: []string{"加纳", "ghana"}},
	{Name: "塞内加尔", Code: "sn", Aliases: []string{"塞内加尔", "senegal"}},
	{Name: "喀麦隆", Code: "cm", Aliases: []string{"喀麦隆", "cameroon"}},
	{Name: "埃塞俄比亚", Code: "et", Aliases: []string{"埃塞俄比亚", "ethiopia"}},
	{Name: "毛里求斯", Code: "mu", Aliases: []string{"毛里求斯", "mauritius"}},
	{Name: "马达加斯加", Code: "mg", Aliases: []string{"马达加斯加", "madagascar"}},
	{Name: "纳米比亚", Code: "na", Aliases: []string{"纳米比亚", "namibia"}},
	{Name: "博茨瓦纳", Code: "bw", Aliases: []string{"博茨瓦纳", "botswana"}},
	{Name: "津巴布韦", Code: "zw", Aliases: []string{"津巴布韦", "zimbabwe"}},
	{Name: "突尼斯", Code: "tn", Aliases: []string{"突尼斯", "tunisia"}},
	{Name: "阿尔及利亚", Code: "dz", Aliases: []string{"阿尔及利亚", "algeria"}},
	{Name: "安哥拉", Code: "ao", Aliases: []string{"安哥拉", "angola"}},
	{Name: "莫桑比克", Code: "mz", Aliases: []string{"莫桑比克", "mozambique"}},
	{Name: "塞舌尔", Code: "sc", Aliases: []string{"塞舌尔", "塞席爾", "seychelles"}},
}

var otherCountry = Country{
	Name: OtherCountryName,
	Code: "other",
}

type aliasMatcher struct {
	country   Country
	alias     string
	isEnglish bool
	runeLen   int
}

var (
	countryByCode map[string]Country
	aliasMatchers []aliasMatcher
)

func init() {
	countryByCode = make(map[string]Country, len(countryDefinitions)+8)
	for i := range countryDefinitions {
		def := countryDefinitions[i]
		if def.Flag == "" {
			def.Flag = createFlag(def.Code)
		}
		countryDefinitions[i] = def

		countryByCode[def.Code] = def
		for _, extra := range def.ExtraCodes {
			countryByCode[extra] = def
		}

		for _, rawAlias := range def.Aliases {
			alias := normalizeText(rawAlias)
			aliasMatchers = append(aliasMatchers, aliasMatcher{
				country:   def,
				alias:     alias,
				isEnglish: isPrintableASCII(alias),
				runeLen:   utf8.RuneCountInString(alias),
			})
		}
	}
	countryByCode[otherCountry.Code] = otherCountry

	// Longer aliases first (e.g. "白俄罗斯" before "俄罗斯", "north korea" before "korea").
	sort.SliceStable(aliasMatchers, func(i, j int) bool {
		return aliasMatchers[i].runeLen > aliasMatchers[j].runeLen
	})
}

func createFlag(code string) string {
	upper := strings.ToUpper(code)
	runes := make([]rune, 0, len(upper))
	for i := 0; i < len(upper); i++ {
		runes = append(runes, rune(127397+int(upper[i])))
	}
	return string(runes)
}

func normalizeText(value string) string {
	decomposed := norm.NFD.String(value)
	var b strings.Builder
	b.Grow(len(decomposed))
	for _, r := range decomposed {
		if unicode.Is(unicode.M, r) {
			continue
		}
		b.WriteRune(unicode.ToLower(r))
	}
	return b.String()
}

func isPrintableASCII(value string) bool {
	if value == "" {
		return false
	}
	for i := 0; i < len(value); i++ {
		if value[i] < 0x20 || value[i] > 0x7E {
			return false
		}
	}
	return true
}

func isASCIILower(b byte) bool {
	return b >= 'a' && b <= 'z'
}

func isASCIILowerOrDigit(b byte) bool {
	return isASCIILower(b) || (b >= '0' && b <= '9')
}

func matchASCIIWordBoundary(value, alias string) bool {
	if alias == "" || len(value) < len(alias) {
		return false
	}
	offset := 0
	for offset <= len(value)-len(alias) {
		idx := strings.Index(value[offset:], alias)
		if idx < 0 {
			return false
		}
		pos := offset + idx
		leftOK := pos == 0 || !isASCIILower(value[pos-1])
		rightOK := pos+len(alias) == len(value) || !isASCIILower(value[pos+len(alias)])
		if leftOK && rightOK {
			return true
		}
		offset = pos + 1
	}
	return false
}

func findLeadingCountryCode(value string) (Country, bool) {
	start := len(value)
	for i, r := range value {
		if unicode.IsLetter(r) || unicode.IsNumber(r) {
			start = i
			break
		}
	}
	rest := value[start:]
	if len(rest) < 2 || !isASCIILower(rest[0]) || !isASCIILower(rest[1]) {
		return Country{}, false
	}
	if len(rest) > 2 && isASCIILower(rest[2]) {
		return Country{}, false
	}
	c, ok := countryByCode[rest[:2]]
	if !ok || c.Code == otherCountry.Code {
		return Country{}, false
	}
	return c, true
}

func findStandaloneCountryCode(value string) (Country, bool) {
	for i := 0; i+1 < len(value); i++ {
		if !isASCIILower(value[i]) || !isASCIILower(value[i+1]) {
			continue
		}
		leftOK := i == 0 || !isASCIILowerOrDigit(value[i-1])
		rightOK := i+2 == len(value) || !isASCIILower(value[i+2])
		if !leftOK || !rightOK {
			continue
		}
		if c, ok := countryByCode[value[i:i+2]]; ok && c.Code != otherCountry.Code {
			return c, true
		}
	}
	return Country{}, false
}

func extractFirstEmojiFlagCode(value string) string {
	const (
		regStart = rune(0x1F1E6)
		regEnd   = rune(0x1F1FF)
	)
	var prev rune
	hasPrev := false
	for _, r := range value {
		if r >= regStart && r <= regEnd {
			if hasPrev {
				return string([]byte{
					byte('a' + (prev - regStart)),
					byte('a' + (r - regStart)),
				})
			}
			prev = r
			hasPrev = true
		} else {
			hasPrev = false
		}
	}
	return ""
}

// HasEmojiFlag reports whether name contains a regional indicator emoji flag pair.
func HasEmojiFlag(name string) bool {
	return extractFirstEmojiFlagCode(name) != ""
}

// DetectCountry detects the country/region represented by a proxy name.
func DetectCountry(name string) (Country, bool) {
	value := normalizeText(name)

	if c, ok := findLeadingCountryCode(value); ok {
		return c, true
	}

	for _, isEnglish := range []bool{false, true} {
		for _, item := range aliasMatchers {
			if item.isEnglish != isEnglish {
				continue
			}
			matched := false
			if isEnglish {
				matched = matchASCIIWordBoundary(value, item.alias)
			} else {
				matched = strings.Contains(value, item.alias)
			}
			if matched {
				return item.country, true
			}
		}
	}

	if c, ok := findStandaloneCountryCode(value); ok {
		return c, true
	}

	if flagCode := extractFirstEmojiFlagCode(value); flagCode != "" {
		if c, ok := countryByCode[flagCode]; ok && c.Code != otherCountry.Code {
			return c, true
		}
	}

	return Country{}, false
}

// DetectCountryName detects the country/region name for a proxy name,
// falling back to OtherCountryName ("其他地区").
func DetectCountryName(name string) string {
	if c, ok := DetectCountry(name); ok {
		return c.Name
	}
	return OtherCountryName
}

// DetectCountryCode returns the uppercase ISO-2 country code detected from name,
// or "" if no known country is matched.
func DetectCountryCode(name string) string {
	if c, ok := DetectCountry(name); ok {
		return strings.ToUpper(c.Code)
	}
	return ""
}

// ResolveCountryByCode looks up a country definition by ISO-2 code, extra code, or "other".
func ResolveCountryByCode(code string) (Country, bool) {
	normalized := strings.ToLower(strings.TrimSpace(code))
	if normalized == "" {
		return Country{}, false
	}
	c, ok := countryByCode[normalized]
	return c, ok
}

// ResolveCountryNameByCode returns the localized country name for a code, or "" if unknown.
func ResolveCountryNameByCode(code string) string {
	if c, ok := ResolveCountryByCode(code); ok {
		return c.Name
	}
	return ""
}

// AddCountryFlagToName prefixes a detected emoji flag when name does not already have one.
func AddCountryFlagToName(name string) string {
	trimmed := strings.TrimSpace(name)
	if trimmed == "" || HasEmojiFlag(trimmed) {
		return trimmed
	}
	c, ok := DetectCountry(trimmed)
	if !ok || c.Flag == "" {
		return trimmed
	}
	return c.Flag + " " + trimmed
}
