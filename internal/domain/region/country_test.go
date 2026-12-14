package region

import "testing"

func TestDetectCountryName_ListedRegions(t *testing.T) {
	cases := []struct {
		proxyName string
		want      string
	}{
		{"IT Milan | 落地 node-it-01", "意大利"},
		{"SC Victoria | 落地 node-sc-01", "塞舌尔"},
		{"RO Bucharest | 落地 node-ro-01", "罗马尼亚"},
		{"CZ Žižkov | 落地 node-cz-01", "捷克"},
		{"IE Dublin | 落地 node-ie-01", "爱尔兰"},
		{"LV Riga | 落地 node-lv-01", "拉脱维亚"},
		{"GE Tbilisi | 落地 node-ge-01", "格鲁吉亚"},
		{"IR Tehran | 落地 node-ir-01", "伊朗"},
		{"PL Warsaw | 落地 node-pl-01", "波兰"},
		{"CN Beijing | 落地 node-cn-01", "中国大陆"},
		{"FI Helsinki | 落地 node-fi-01", "芬兰"},
		{"SE Stockholm | 落地 node-se-01", "瑞典"},
		{"CH Zurich | 落地 node-ch-01", "瑞士"},
		{"HU Budapest | 落地 node-hu-01", "匈牙利"},
		{"IL Tel Aviv | 落地 node-il-01", "以色列"},
		{"LU Luxembourg | 落地 node-lu-01", "卢森堡"},
		{"EC Quito | 落地 node-ec-01", "厄瓜多尔"},
		{"AT Vienna | 落地 node-at-01", "奥地利"},
	}
	for _, tc := range cases {
		if got := DetectCountryName(tc.proxyName); got != tc.want {
			t.Errorf("DetectCountryName(%q) = %q, want %q", tc.proxyName, got, tc.want)
		}
	}
}

func TestDetectCountryName_ExtendedRegions(t *testing.T) {
	cases := []struct {
		proxyName string
		want      string
	}{
		{"MO Macau | 落地 relay-01", "澳门"},
		{"NZ Auckland | 落地 relay-02", "新西兰"},
		{"TR Istanbul | 落地 relay-03", "土耳其"},
		{"ES Madrid | 落地 relay-04", "西班牙"},
		{"PT Lisbon | 落地 relay-05", "葡萄牙"},
		{"BE Brussels | 落地 relay-06", "比利时"},
		{"DK Copenhagen | 落地 relay-07", "丹麦"},
		{"NO Oslo | 落地 relay-08", "挪威"},
		{"IS Reykjavik | 落地 relay-09", "冰岛"},
		{"EE Tallinn | 落地 relay-10", "爱沙尼亚"},
		{"LT Vilnius | 落地 relay-11", "立陶宛"},
		{"UA Kyiv | 落地 relay-12", "乌克兰"},
		{"RS Belgrade | 落地 relay-13", "塞尔维亚"},
		{"BG Sofia | 落地 relay-14", "保加利亚"},
		{"GR Athens | 落地 relay-15", "希腊"},
		{"HR Zagreb | 落地 relay-16", "克罗地亚"},
		{"MX Mexico City | 落地 relay-17", "墨西哥"},
		{"BR Sao Paulo | 落地 relay-18", "巴西"},
		{"AR Buenos Aires | 落地 relay-19", "阿根廷"},
		{"CL Santiago | 落地 relay-20", "智利"},
		{"ZA Johannesburg | 落地 relay-21", "南非"},
		{"EG Cairo | 落地 relay-22", "埃及"},
		{"AE Dubai | 落地 relay-23", "阿联酋"},
		{"SA Riyadh | 落地 relay-24", "沙特阿拉伯"},
		{"PK Karachi | 落地 relay-25", "巴基斯坦"},
		{"BD Dhaka | 落地 relay-26", "孟加拉国"},
		{"LK Colombo | 落地 relay-27", "斯里兰卡"},
		{"NP Kathmandu | 落地 relay-28", "尼泊尔"},
		{"KZ Almaty | 落地 relay-29", "哈萨克斯坦"},
		{"UZ Tashkent | 落地 relay-30", "乌兹别克斯坦"},
		{"AZ Baku | 落地 relay-31", "阿塞拜疆"},
	}
	for _, tc := range cases {
		if got := DetectCountryName(tc.proxyName); got != tc.want {
			t.Errorf("DetectCountryName(%q) = %q, want %q", tc.proxyName, got, tc.want)
		}
	}
}

func TestDetectCountryName_LeadingCodePriorityAndWordBoundaries(t *testing.T) {
	cases := []struct {
		proxyName string
		want      string
	}{
		{"IE Dublin | 落地 node-ie-02", "爱尔兰"},
		{"CN Beijing | 落地 node-cn-02", "中国大陆"},
		{"FI Helsinki | 落地 node-fi-02", "芬兰"},
		{"SE Lerum | 落地 node-ru-02", "瑞典"},
		{"RO Bucharest | 落地 node-au-02", "罗马尼亚"},
		{"CA Toronto | 落地 node-us-02", "加拿大"},
		{"US Atlanta | 落地 node-cz-02", "美国"},
		{"Ireland relay", "爱尔兰"},
		{"Austria relay", "奥地利"},
		{"Australia relay", "澳大利亚"},
		{"Internet relay", "其他地区"},
		{"Seattle relay", "其他地区"},
	}
	for _, tc := range cases {
		if got := DetectCountryName(tc.proxyName); got != tc.want {
			t.Errorf("DetectCountryName(%q) = %q, want %q", tc.proxyName, got, tc.want)
		}
	}
}

func TestDetectCountryName_BoundaryAndSpecificNamePriority(t *testing.T) {
	cases := []struct {
		proxyName string
		want      string
	}{
		{"HK香港-示例", "香港"},
		{"HKT-动态商宽-示例", "香港"},
		{"TW01", "台湾"},
		{"[CA] Toronto | example-sampleus", "加拿大"},
		{"🇨🇳 TW Puyan", "台湾"},
		{"线路 TW01", "台湾"},
		{"🇨🇳 线路 TW01", "台湾"},
		{"🇨🇳 台湾入口", "台湾"},
		{"臺灣入口", "台湾"},
		{"中国澳门", "澳门"},
		{"🇭🇰 CN 北京", "中国大陆"},
		{"首尔入口", "韩国"},
		{"伦敦入口", "英国"},
		{"白俄罗斯入口", "白俄罗斯"},
		{"白俄羅斯入口", "白俄罗斯"},
		{"印度尼西亚入口", "印尼"},
		{"示例 Germany2", "德国"},
		{"示例 GERMANY", "德国"},
		{"Beijing relay", "其他地区"},
		{"Lerum relay", "其他地区"},
		{"示例 example-sampleus", "其他地区"},
		{"示例 example-sampleau", "其他地区"},
		{"示例 UID424", "其他地区"},
		{"notgermany relay", "其他地区"},
		{"unknown relay xUS", "其他地区"},
		{"unknown relay USx", "其他地区"},
		{"unknown relay 1US", "其他地区"},
		{"", "其他地区"},
	}
	for _, tc := range cases {
		if got := DetectCountryName(tc.proxyName); got != tc.want {
			t.Errorf("DetectCountryName(%q) = %q, want %q", tc.proxyName, got, tc.want)
		}
		flagged := AddCountryFlagToName(tc.proxyName)
		if got := DetectCountryName(flagged); got != tc.want {
			t.Errorf("DetectCountryName(AddCountryFlagToName(%q)=%q) = %q, want %q", tc.proxyName, flagged, got, tc.want)
		}
	}
}

func TestDetectCountryName_FullNamesFlagsAndAccents(t *testing.T) {
	cases := []struct {
		proxyName string
		want      string
	}{
		{"North Korea relay", "朝鲜"},
		{"South Korea relay", "韩国"},
		{"Türkiye relay", "土耳其"},
		{"🇨🇦 Toronto relay", "加拿大"},
		{"🇹🇼 Puyan relay", "台湾"},
		{"Example City [US] relay", "美国"},
		{"Example City / SG", "新加坡"},
		{"中国香港 relay", "香港"},
		{"中国台湾 relay", "台湾"},
	}
	for _, tc := range cases {
		if got := DetectCountryName(tc.proxyName); got != tc.want {
			t.Errorf("DetectCountryName(%q) = %q, want %q", tc.proxyName, got, tc.want)
		}
	}
}

func TestAddCountryFlagToName(t *testing.T) {
	if got := AddCountryFlagToName("TW Puyan | 落地 relay-01"); got != "🇨🇳 TW Puyan | 落地 relay-01" {
		t.Fatalf("got %q", got)
	}
	if got := AddCountryFlagToName("IT Milan | 落地 relay-02"); got != "🇮🇹 IT Milan | 落地 relay-02" {
		t.Fatalf("got %q", got)
	}
	if got := AddCountryFlagToName("🇺🇸 美国入口"); got != "🇺🇸 美国入口" {
		t.Fatalf("got %q", got)
	}
	if got := AddCountryFlagToName("未知节点"); got != "未知节点" {
		t.Fatalf("got %q", got)
	}

	decoratedTaiwan := AddCountryFlagToName("TW Puyan")
	if decoratedTaiwan != "🇨🇳 TW Puyan" {
		t.Fatalf("decoratedTaiwan = %q", decoratedTaiwan)
	}
	if got := DetectCountryName(decoratedTaiwan); got != "台湾" {
		t.Fatalf("DetectCountryName(%q) = %q", decoratedTaiwan, got)
	}
}

func TestResolveCountryAndExports(t *testing.T) {
	if got := ResolveCountryNameByCode("GB"); got != "英国" {
		t.Fatalf("GB = %q", got)
	}
	if got := ResolveCountryNameByCode("uk"); got != "英国" {
		t.Fatalf("uk = %q", got)
	}
	if got := ResolveCountryNameByCode("SC"); got != "塞舌尔" {
		t.Fatalf("SC = %q", got)
	}
	if got := ResolveCountryNameByCode("other"); got != "其他地区" {
		t.Fatalf("other = %q", got)
	}
	if got := ResolveCountryNameByCode("xx"); got != "" {
		t.Fatalf("xx = %q", got)
	}
	if c, ok := ResolveCountryByCode("tw"); !ok || c.Name != "台湾" || c.Flag != "🇨🇳" || c.Code != "tw" {
		t.Fatalf("ResolveCountryByCode(tw) = %+v, %v", c, ok)
	}
	if _, ok := ResolveCountryByCode("xx"); ok {
		t.Fatal("expected xx not found")
	}

	if !HasEmojiFlag("🇯🇵 日本") {
		t.Fatal("expected HasEmojiFlag true")
	}
	if HasEmojiFlag("JP 日本") {
		t.Fatal("expected HasEmojiFlag false")
	}

	if c, ok := DetectCountry("UK London"); !ok || c.Code != "gb" || c.Name != "英国" {
		t.Fatalf("DetectCountry(UK London) = %+v, %v", c, ok)
	}
	if _, ok := DetectCountry("unknown node"); ok {
		t.Fatal("expected unknown node not found")
	}
	if got := DetectCountryCode("uk london"); got != "GB" {
		t.Fatalf("DetectCountryCode = %q", got)
	}
	if got := DetectCountryCode("unknown node"); got != "" {
		t.Fatalf("DetectCountryCode(unknown) = %q", got)
	}
	if len(countryDefinitions) != 128 {
		t.Fatalf("expected 128 country definitions, got %d", len(countryDefinitions))
	}
}
