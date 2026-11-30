// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

package engine

import "testing"

func TestAnchoredAndTranslated(t *testing.T) {
	re := CompileXSD("bc")
	if re == nil || !re.MatchString("bc") || re.MatchString("abcd") {
		t.Fatal("bc is anchored")
	}
	alt := CompileXSD("a|b")
	if alt == nil || alt.MatchString("ab") {
		t.Fatal("a top-level alternation stays inside the anchors")
	}
	name := CompileXSD(`\i\c*`)
	if name == nil || !name.MatchString("x-1") {
		t.Fatal(`\i\c* matches x-1`)
	}
	if CompileXSD("[a-z-[aeiou]]") != nil {
		t.Fatal("class subtraction is refused")
	}
}
