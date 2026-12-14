package clashrender

import (
	"fmt"
	"math"
	"reflect"
	"regexp"
	"sort"
	"strconv"
	"strings"

	goccyyaml "github.com/goccy/go-yaml"
	"gopkg.in/yaml.v3"
)

type overrideMode string

const (
	modeMerge   overrideMode = "merge"
	modeReplace overrideMode = "replace"
	modePrepend overrideMode = "prepend"
	modeAppend  overrideMode = "append"
)

var validMatchOperators = map[string]struct{}{
	"equals":      {},
	"in":          {},
	"notIn":       {},
	"includes":    {},
	"notIncludes": {},
	"startsWith":  {},
	"endsWith":    {},
	"regex":       {},
	"exists":      {},
}

var validPatchOps = map[string]struct{}{
	"merge":   {},
	"replace": {},
	"remove":  {},
	"upsert":  {},
}

// NormalizeValue normalizes numeric, map, and slice types across YAML/JSON
// libraries so downstream comparisons and merges behave uniformly.
func NormalizeValue(value any) any {
	if value == nil {
		return nil
	}
	switch v := value.(type) {
	case bool, string:
		return v
	case int:
		return int64(v)
	case int8:
		return int64(v)
	case int16:
		return int64(v)
	case int32:
		return int64(v)
	case int64:
		return v
	case uint:
		if uint64(v) <= math.MaxInt64 {
			return int64(v)
		}
		return uint64(v)
	case uint8:
		return int64(v)
	case uint16:
		return int64(v)
	case uint32:
		return int64(v)
	case uint64:
		if v <= math.MaxInt64 {
			return int64(v)
		}
		return v
	case float32:
		return float64(v)
	case float64:
		return v
	case map[string]any:
		out := make(map[string]any, len(v))
		for k, val := range v {
			out[k] = NormalizeValue(val)
		}
		return out
	case map[any]any:
		out := make(map[string]any, len(v))
		for k, val := range v {
			out[fmt.Sprint(k)] = NormalizeValue(val)
		}
		return out
	case goccyyaml.MapSlice:
		out := make(map[string]any, len(v))
		for _, item := range v {
			out[fmt.Sprint(item.Key)] = NormalizeValue(item.Value)
		}
		return out
	case []any:
		out := make([]any, len(v))
		for i, item := range v {
			out[i] = NormalizeValue(item)
		}
		return out
	case []string:
		out := make([]any, len(v))
		for i, item := range v {
			out[i] = item
		}
		return out
	case []map[string]any:
		out := make([]any, len(v))
		for i, item := range v {
			out[i] = NormalizeValue(item)
		}
		return out
	}

	rv := reflect.ValueOf(value)
	switch rv.Kind() {
	case reflect.Map:
		out := make(map[string]any, rv.Len())
		iter := rv.MapRange()
		for iter.Next() {
			out[fmt.Sprint(iter.Key().Interface())] = NormalizeValue(iter.Value().Interface())
		}
		return out
	case reflect.Slice, reflect.Array:
		out := make([]any, rv.Len())
		for i := 0; i < rv.Len(); i++ {
			out[i] = NormalizeValue(rv.Index(i).Interface())
		}
		return out
	default:
		return value
	}
}

func normalizeMap(m map[string]any) map[string]any {
	if m == nil {
		return map[string]any{}
	}
	res, ok := NormalizeValue(m).(map[string]any)
	if !ok {
		return map[string]any{}
	}
	return res
}

func cloneValue(value any) any {
	return NormalizeValue(value)
}

func cloneMap(m map[string]any) map[string]any {
	return normalizeMap(m)
}

func cloneSlice(s []any) []any {
	if s == nil {
		return []any{}
	}
	out := make([]any, len(s))
	for i, item := range s {
		out[i] = cloneValue(item)
	}
	return out
}

// StableStringify returns a canonical deterministic string representation of value,
// normalizing integers, floats, and sorted map keys.
func StableStringify(value any) string {
	v := NormalizeValue(value)
	return stableStringifyNormalized(v)
}

func stableStringifyNormalized(v any) string {
	if v == nil {
		return "null"
	}
	switch val := v.(type) {
	case bool:
		if val {
			return "true"
		}
		return "false"
	case string:
		return strconv.Quote(val)
	case int64:
		return strconv.FormatInt(val, 10)
	case uint64:
		return strconv.FormatUint(val, 10)
	case float64:
		if math.IsNaN(val) || math.IsInf(val, 0) {
			return "null"
		}
		if math.Trunc(val) == val && val >= -9223372036854775808 && val < 9223372036854775808 {
			return strconv.FormatInt(int64(val), 10)
		}
		return strconv.FormatFloat(val, 'g', -1, 64)
	case []any:
		var b strings.Builder
		b.WriteByte('[')
		for i, item := range val {
			if i > 0 {
				b.WriteByte(',')
			}
			b.WriteString(stableStringifyNormalized(item))
		}
		b.WriteByte(']')
		return b.String()
	case map[string]any:
		keys := make([]string, 0, len(val))
		for k := range val {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		var b strings.Builder
		b.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				b.WriteByte(',')
			}
			b.WriteString(strconv.Quote(k))
			b.WriteByte(':')
			b.WriteString(stableStringifyNormalized(val[k]))
		}
		b.WriteByte('}')
		return b.String()
	default:
		return strconv.Quote(fmt.Sprint(val))
	}
}

func valuesEqual(left, right any) bool {
	return StableStringify(left) == StableStringify(right)
}

// DeepClean recursively removes nil values, empty slices, and empty maps from
// objects, matching sub2clash-workers deepClean semantics.
func DeepClean(value any) any {
	v := NormalizeValue(value)
	return deepCleanNormalized(v)
}

func deepCleanNormalized(value any) any {
	switch v := value.(type) {
	case []any:
		cleaned := make([]any, 0, len(v))
		for _, item := range v {
			c := deepCleanNormalized(item)
			if c != nil {
				cleaned = append(cleaned, c)
			}
		}
		return cleaned
	case map[string]any:
		out := make(map[string]any, len(v))
		for k, item := range v {
			c := deepCleanNormalized(item)
			if isEmptyCleanedValue(c) {
				continue
			}
			out[k] = c
		}
		return out
	default:
		return value
	}
}

func isEmptyCleanedValue(v any) bool {
	if v == nil {
		return true
	}
	switch val := v.(type) {
	case []any:
		return len(val) == 0
	case map[string]any:
		return len(val) == 0
	default:
		return false
	}
}

func unwrapEscapedKey(key string) string {
	if len(key) >= 2 && strings.HasPrefix(key, "<") && strings.HasSuffix(key, ">") {
		return key[1 : len(key)-1]
	}
	return key
}

func parseOverrideKey(rawKey string) (string, overrideMode) {
	if strings.HasPrefix(rawKey, "+") {
		return unwrapEscapedKey(rawKey[1:]), modePrepend
	}
	if len(rawKey) >= 2 && strings.HasPrefix(rawKey, "<") && strings.HasSuffix(rawKey, ">") {
		return rawKey[1 : len(rawKey)-1], modeMerge
	}
	if strings.HasSuffix(rawKey, "!") {
		return unwrapEscapedKey(rawKey[:len(rawKey)-1]), modeReplace
	}
	if strings.HasSuffix(rawKey, "+") {
		return unwrapEscapedKey(rawKey[:len(rawKey)-1]), modeAppend
	}
	return unwrapEscapedKey(rawKey), modeMerge
}

func formatPath(base, key string) string {
	if base == "" {
		return key
	}
	return base + "." + key
}

func splitPath(path string) []string {
	parts := strings.Split(path, ".")
	out := make([]string, 0, len(parts))
	for _, part := range parts {
		trimmed := strings.TrimSpace(part)
		if trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}

func getPathValue(root any, path string) (any, bool) {
	if path == "" {
		return root, true
	}
	current := root
	for _, segment := range splitPath(path) {
		switch container := current.(type) {
		case map[string]any:
			val, ok := container[segment]
			if !ok {
				return nil, false
			}
			current = val
		case []any:
			idx, err := strconv.Atoi(segment)
			if err != nil || idx < 0 || idx >= len(container) {
				return nil, false
			}
			current = container[idx]
		default:
			return nil, false
		}
	}
	return current, true
}

func resolveArrayTarget(root map[string]any, rawPath, errorPath string) (map[string]any, string, error) {
	if strings.TrimSpace(rawPath) == "" {
		return nil, "", fmt.Errorf("%s: patch.target 必须是非空字符串", errorPath)
	}
	segments := splitPath(rawPath)
	if len(segments) == 0 {
		return nil, "", fmt.Errorf("%s: patch.target 必须是非空字符串", errorPath)
	}

	parent := root
	for i := 0; i < len(segments)-1; i++ {
		seg := segments[i]
		next, ok := parent[seg].(map[string]any)
		if !ok {
			return nil, "", fmt.Errorf("%s: patch.target 必须指向已存在的对象路径", errorPath)
		}
		parent = next
	}

	key := segments[len(segments)-1]
	if _, ok := parent[key].([]any); !ok {
		return nil, "", fmt.Errorf("%s: patch.target 必须指向数组字段", errorPath)
	}
	return parent, key, nil
}

func mergeArray(baseValue any, baseExists bool, incomingValue any, mode overrideMode, path string) ([]any, error) {
	incomingSlice, ok := incomingValue.([]any)
	if !ok {
		return nil, fmt.Errorf("%s: 覆写数组操作的值必须是数组", path)
	}

	var currentSlice []any
	if baseExists {
		cs, ok := baseValue.([]any)
		if !ok {
			return nil, fmt.Errorf("%s: 覆写数组操作仅支持数组字段", path)
		}
		currentSlice = cloneSlice(cs)
	} else {
		currentSlice = []any{}
	}

	incoming := cloneSlice(incomingSlice)
	if mode == modePrepend {
		out := make([]any, 0, len(incoming)+len(currentSlice))
		out = append(out, incoming...)
		out = append(out, currentSlice...)
		return out, nil
	}
	out := make([]any, 0, len(currentSlice)+len(incoming))
	out = append(out, currentSlice...)
	out = append(out, incoming...)
	return out, nil
}

func mergeValue(baseValue any, incomingValue any, path string) (any, error) {
	if incomingMap, ok := incomingValue.(map[string]any); ok {
		baseMap, ok := baseValue.(map[string]any)
		if !ok {
			baseMap = map[string]any{}
		}
		return mergeObject(baseMap, incomingMap, path)
	}
	return cloneValue(incomingValue), nil
}

func mergeObject(baseObject, overrideObject map[string]any, path string) (map[string]any, error) {
	next := cloneMap(baseObject)

	keys := make([]string, 0, len(overrideObject))
	for k := range overrideObject {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	for _, rawKey := range keys {
		incomingValue := overrideObject[rawKey]
		key, mode := parseOverrideKey(rawKey)
		nextPath := formatPath(path, key)
		currentValue, exists := next[key]

		switch mode {
		case modeReplace:
			next[key] = cloneValue(incomingValue)
		case modePrepend, modeAppend:
			merged, err := mergeArray(currentValue, exists, incomingValue, mode, nextPath)
			if err != nil {
				return nil, err
			}
			next[key] = merged
		default:
			merged, err := mergeValue(currentValue, incomingValue, nextPath)
			if err != nil {
				return nil, err
			}
			next[key] = merged
		}
	}

	return next, nil
}

func isOperatorMatcher(condition any) bool {
	m, ok := condition.(map[string]any)
	if !ok || len(m) == 0 {
		return false
	}
	for k := range m {
		if _, valid := validMatchOperators[k]; !valid {
			return false
		}
	}
	return true
}

func isTruthy(v any) bool {
	if v == nil {
		return false
	}
	switch val := v.(type) {
	case bool:
		return val
	case string:
		return val != ""
	case int64:
		return val != 0
	case uint64:
		return val != 0
	case float64:
		return val != 0 && !math.IsNaN(val)
	default:
		return true
	}
}

func evaluateMatchOperator(actual any, actualExists bool, operator string, expected any, path string) (bool, error) {
	switch operator {
	case "equals":
		return actualExists && valuesEqual(actual, expected), nil
	case "in":
		candidates, ok := expected.([]any)
		if !ok {
			return false, fmt.Errorf("%s: match.in 必须是数组", path)
		}
		if !actualExists {
			return false, nil
		}
		for _, candidate := range candidates {
			if valuesEqual(actual, candidate) {
				return true, nil
			}
		}
		return false, nil
	case "notIn":
		candidates, ok := expected.([]any)
		if !ok {
			return false, fmt.Errorf("%s: match.notIn 必须是数组", path)
		}
		if !actualExists {
			return true, nil
		}
		for _, candidate := range candidates {
			if valuesEqual(actual, candidate) {
				return false, nil
			}
		}
		return true, nil
	case "includes":
		if !actualExists {
			return false, nil
		}
		switch val := actual.(type) {
		case string:
			return strings.Contains(val, fmt.Sprint(expected)), nil
		case []any:
			for _, item := range val {
				if valuesEqual(item, expected) {
					return true, nil
				}
			}
			return false, nil
		default:
			return false, nil
		}
	case "notIncludes":
		ok, err := evaluateMatchOperator(actual, actualExists, "includes", expected, path)
		if err != nil {
			return false, err
		}
		return !ok, nil
	case "startsWith":
		if !actualExists {
			return false, nil
		}
		s, ok := actual.(string)
		return ok && strings.HasPrefix(s, fmt.Sprint(expected)), nil
	case "endsWith":
		if !actualExists {
			return false, nil
		}
		s, ok := actual.(string)
		return ok && strings.HasSuffix(s, fmt.Sprint(expected)), nil
	case "regex":
		re, err := regexp.Compile(fmt.Sprint(expected))
		if err != nil {
			return false, fmt.Errorf("%s: match.regex 非法: %w", path, err)
		}
		if !actualExists {
			return false, nil
		}
		s, ok := actual.(string)
		return ok && re.MatchString(s), nil
	case "exists":
		return actualExists == isTruthy(expected), nil
	default:
		return false, nil
	}
}

func matchesCondition(actual any, actualExists bool, condition any, path string) (bool, error) {
	if isOperatorMatcher(condition) {
		condMap := condition.(map[string]any)
		keys := make([]string, 0, len(condMap))
		for k := range condMap {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, op := range keys {
			matched, err := evaluateMatchOperator(actual, actualExists, op, condMap[op], formatPath(path, op))
			if err != nil {
				return false, err
			}
			if !matched {
				return false, nil
			}
		}
		return true, nil
	}
	return actualExists && valuesEqual(actual, condition), nil
}

func matchesItem(item any, matchSpec any, hasMatch bool, path string) (bool, error) {
	if !hasMatch {
		return true, nil
	}
	matchMap, ok := matchSpec.(map[string]any)
	if !ok {
		return false, fmt.Errorf("%s: patch.match 必须是对象", path)
	}
	keys := make([]string, 0, len(matchMap))
	for k := range matchMap {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	for _, fieldPath := range keys {
		var actual any
		var exists bool
		if fieldPath == "$self" {
			actual = item
			exists = true
		} else {
			actual, exists = getPathValue(item, fieldPath)
		}
		matched, err := matchesCondition(actual, exists, matchMap[fieldPath], formatPath(path, fieldPath))
		if err != nil {
			return false, err
		}
		if !matched {
			return false, nil
		}
	}
	return true, nil
}

func executeSelect(selectRaw any, rootConfig map[string]any, path string) ([]any, error) {
	selectSpec, ok := selectRaw.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("%s: $select 必须是对象", path)
	}
	fromStr, ok := selectSpec["from"].(string)
	if !ok || strings.TrimSpace(fromStr) == "" {
		return nil, fmt.Errorf("%s: $select.from 必须是非空字符串", path)
	}

	sourceRaw, exists := getPathValue(rootConfig, fromStr)
	source, isSlice := sourceRaw.([]any)
	if !exists || !isSlice {
		return nil, fmt.Errorf("%s: $select.from 必须指向数组字段", formatPath(path, "from"))
	}

	whereSpec, hasWhere := selectSpec["where"]
	fieldSpec, _ := selectSpec["field"].(string)

	result := make([]any, 0, len(source))
	for _, item := range source {
		matched, err := matchesItem(item, whereSpec, hasWhere, formatPath(path, "where"))
		if err != nil {
			return nil, err
		}
		if !matched {
			continue
		}
		if fieldSpec == "" {
			result = append(result, cloneValue(item))
			continue
		}
		if val, ok := getPathValue(item, fieldSpec); ok {
			result = append(result, cloneValue(val))
		}
	}
	return result, nil
}

func resolveTemplateValue(template any, rootConfig map[string]any, path string) (any, error) {
	switch v := template.(type) {
	case []any:
		out := make([]any, len(v))
		for i, item := range v {
			resolved, err := resolveTemplateValue(item, rootConfig, fmt.Sprintf("%s[%d]", path, i))
			if err != nil {
				return nil, err
			}
			out[i] = resolved
		}
		return out, nil
	case map[string]any:
		if len(v) == 1 {
			if selectSpec, ok := v["$select"]; ok {
				selectPath := path
				if selectPath == "" {
					selectPath = "$select"
				}
				return executeSelect(selectSpec, rootConfig, selectPath)
			}
		}
		out := make(map[string]any, len(v))
		keys := make([]string, 0, len(v))
		for k := range v {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			resolved, err := resolveTemplateValue(v[k], rootConfig, formatPath(path, k))
			if err != nil {
				return nil, err
			}
			out[k] = resolved
		}
		return out, nil
	default:
		return cloneValue(v), nil
	}
}

func mergeMatchedItems(array []any, matchedIndexes []int, resolvedValue any, path string) error {
	valueMap, ok := resolvedValue.(map[string]any)
	if !ok {
		return fmt.Errorf("%s: patch.value 必须是对象", formatPath(path, "value"))
	}
	for _, idx := range matchedIndexes {
		itemMap, ok := array[idx].(map[string]any)
		if !ok {
			return fmt.Errorf("%s: patch.merge 仅支持对象数组", path)
		}
		merged, err := mergeObject(itemMap, valueMap, fmt.Sprintf("%s[%d]", path, idx))
		if err != nil {
			return err
		}
		array[idx] = merged
	}
	return nil
}

func applyPatch(rootConfig map[string]any, patchRaw any, path string) error {
	patch, ok := patchRaw.(map[string]any)
	if !ok {
		return fmt.Errorf("%s: patch 必须是对象", path)
	}

	op, _ := patch["op"].(string)
	if _, valid := validPatchOps[op]; !valid {
		return fmt.Errorf("%s: patch.op 仅支持 merge / replace / remove / upsert", formatPath(path, "op"))
	}

	targetStr, _ := patch["target"].(string)
	parent, targetKey, err := resolveArrayTarget(rootConfig, targetStr, formatPath(path, "target"))
	if err != nil {
		return err
	}
	array := parent[targetKey].([]any)

	matchSpec, hasMatch := patch["match"]
	matchedIndexes := make([]int, 0)
	matchedSet := make(map[int]struct{})
	for i, item := range array {
		matched, err := matchesItem(item, matchSpec, hasMatch, formatPath(path, "match"))
		if err != nil {
			return err
		}
		if matched {
			matchedIndexes = append(matchedIndexes, i)
			matchedSet[i] = struct{}{}
		}
	}

	rawValue, hasValue := patch["value"]

	switch op {
	case "merge":
		if !hasValue {
			return fmt.Errorf("%s: patch.value 不能为空", formatPath(path, "value"))
		}
		resolved, err := resolveTemplateValue(rawValue, rootConfig, formatPath(path, "value"))
		if err != nil {
			return err
		}
		if len(matchedIndexes) == 0 {
			return nil
		}
		return mergeMatchedItems(array, matchedIndexes, resolved, path)

	case "replace":
		if !hasValue {
			return fmt.Errorf("%s: patch.value 不能为空", formatPath(path, "value"))
		}
		resolved, err := resolveTemplateValue(rawValue, rootConfig, formatPath(path, "value"))
		if err != nil {
			return err
		}
		for _, idx := range matchedIndexes {
			array[idx] = cloneValue(resolved)
		}
		return nil

	case "remove":
		filtered := make([]any, 0, len(array)-len(matchedIndexes))
		for i, item := range array {
			if _, drop := matchedSet[i]; !drop {
				filtered = append(filtered, item)
			}
		}
		parent[targetKey] = filtered
		return nil

	case "upsert":
		if !hasValue {
			return fmt.Errorf("%s: patch.value 不能为空", formatPath(path, "value"))
		}
		resolved, err := resolveTemplateValue(rawValue, rootConfig, formatPath(path, "value"))
		if err != nil {
			return err
		}
		if len(matchedIndexes) > 0 {
			if _, isMap := resolved.(map[string]any); isMap {
				return mergeMatchedItems(array, matchedIndexes, resolved, path)
			}
			for _, idx := range matchedIndexes {
				array[idx] = cloneValue(resolved)
			}
			return nil
		}

		position := "end"
		if rawPos, hasPos := patch["position"]; hasPos {
			posStr, ok := rawPos.(string)
			if !ok || (posStr != "start" && posStr != "end") {
				return fmt.Errorf("%s: patch.position 仅支持 start 或 end", formatPath(path, "position"))
			}
			position = posStr
		}
		if position == "start" {
			next := make([]any, 0, len(array)+1)
			next = append(next, cloneValue(resolved))
			next = append(next, array...)
			parent[targetKey] = next
		} else {
			next := make([]any, 0, len(array)+1)
			next = append(next, array...)
			next = append(next, cloneValue(resolved))
			parent[targetKey] = next
		}
		return nil
	}

	return nil
}

func applyPatches(baseConfig map[string]any, patchesRaw any) (map[string]any, error) {
	patches, ok := patchesRaw.([]any)
	if !ok {
		return nil, fmt.Errorf("$patches: $patches 必须是数组")
	}
	next := cloneMap(baseConfig)
	for i, patch := range patches {
		if err := applyPatch(next, patch, fmt.Sprintf("$patches[%d]", i)); err != nil {
			return nil, err
		}
	}
	return next, nil
}

// ApplyParsedOverride applies a parsed override object (supporting key!, +key,
// key+, <...>, $patches, match, and $select) on top of baseConfig.
func ApplyParsedOverride(baseConfig map[string]any, overrideObject map[string]any) (map[string]any, error) {
	if overrideObject == nil {
		return nil, fmt.Errorf("覆写对象顶层必须是对象")
	}

	base := normalizeMap(baseConfig)
	plainOverride := normalizeMap(overrideObject)

	patches, hasPatches := plainOverride["$patches"]
	delete(plainOverride, "$patches")

	if len(plainOverride) == 0 && !hasPatches {
		return base, nil
	}

	merged, err := mergeObject(base, plainOverride, "")
	if err != nil {
		return nil, err
	}
	if !hasPatches {
		return merged, nil
	}
	return applyPatches(merged, patches)
}

func parseYAMLObject(content string, parseErrMsg, topLevelErrMsg string) (map[string]any, error) {
	var parsed any
	if err := yaml.Unmarshal([]byte(content), &parsed); err != nil {
		return nil, fmt.Errorf("%s: %w", parseErrMsg, err)
	}
	normalized := NormalizeValue(parsed)
	obj, ok := normalized.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("%s", topLevelErrMsg)
	}
	return obj, nil
}

// ApplyYamlOverride parses overrideContent as YAML and applies it to baseConfig.
func ApplyYamlOverride(baseConfig map[string]any, overrideContent string) (map[string]any, error) {
	if strings.TrimSpace(overrideContent) == "" {
		return cloneMap(baseConfig), nil
	}
	overrideObj, err := parseYAMLObject(overrideContent, "覆写 YAML 解析失败", "覆写 YAML 顶层必须是对象")
	if err != nil {
		return nil, err
	}
	return ApplyParsedOverride(baseConfig, overrideObj)
}

// ValidateTemplateYAML checks that content is non-empty YAML whose top-level value is an object.
func ValidateTemplateYAML(content string) error {
	if strings.TrimSpace(content) == "" {
		return fmt.Errorf("模板内容不能为空")
	}
	_, err := parseYAMLObject(content, "模板 YAML 解析失败", "模板 YAML 顶层必须是对象")
	return err
}

// ValidateOverrideYAML checks that non-empty override YAML parses as a top-level object.
func ValidateOverrideYAML(content string) error {
	if err := ValidateOverrideSize(content); err != nil {
		return err
	}
	if strings.TrimSpace(content) == "" {
		return nil
	}
	_, err := parseYAMLObject(content, "覆写 YAML 解析失败", "覆写 YAML 顶层必须是对象")
	return err
}
