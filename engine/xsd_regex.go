// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

package engine

import "regexp"

// CompileXSD translates an XML Schema regular expression into an anchored
// RE2 pattern. Class subtraction is refused. The four name-character escapes
// are expanded; \d, \s and \w become their ASCII classes.
func CompileXSD(pattern string) *regexp.Regexp {
	if hasClassSubtraction(pattern) {
		return nil
	}
	var b []byte
	b = append(b, "^(?:"...)
	for i := 0; i < len(pattern); i++ {
		c := pattern[i]
		if c != '\\' {
			b = append(b, c)
			continue
		}
		if i+1 >= len(pattern) {
			b = append(b, '\\')
			break
		}
		i++
		other := pattern[i]
		switch other {
		case 'i':
			b = append(b, "[A-Za-z_:]"...)
		case 'I':
			b = append(b, "[^A-Za-z_:]"...)
		case 'c':
			b = append(b, `[A-Za-z0-9_:\.\-]`...)
		case 'C':
			b = append(b, `[^A-Za-z0-9_:\.\-]`...)
		case 'd':
			b = append(b, "[0-9]"...)
		case 'D':
			b = append(b, "[^0-9]"...)
		case 's':
			b = append(b, "[ \t\n\r]"...)
		case 'S':
			b = append(b, "[^ \t\n\r]"...)
		case 'w':
			b = append(b, "[A-Za-z0-9_]"...)
		case 'W':
			b = append(b, "[^A-Za-z0-9_]"...)
		default:
			b = append(b, '\\', other)
		}
	}
	b = append(b, ")$"...)
	re, err := regexp.Compile(string(b))
	if err != nil {
		return nil
	}
	return re
}

func hasClassSubtraction(pattern string) bool {
	for start := 0; start < len(pattern); start++ {
		if pattern[start] != '[' {
			continue
		}
		end := indexFrom(pattern, ']', start+1)
		if end < 0 {
			end = len(pattern)
		}
		if containsRange(pattern[start+1:end], "-[") {
			return true
		}
		start = end
	}
	return false
}

func indexFrom(s string, c byte, from int) int {
	for i := from; i < len(s); i++ {
		if s[i] == c {
			return i
		}
	}
	return -1
}

func containsRange(s, sub string) bool {
	return len(s) >= len(sub) && (s == sub || len(sub) == 0 || indexSlice(s, sub) >= 0)
}

func indexSlice(s, sub string) int {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return i
		}
	}
	return -1
}
