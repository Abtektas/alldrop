package main

import "testing"

func TestQuotedText(t *testing.T) {
	text := "a \"quote\" & a \\ backslash\nİkinci satır"
	out, err := script("return " + quoted(text)).Output()
	if err != nil || string(out) != text+"\n" {
		t.Errorf("%q, %v", out, err)
	}
}
