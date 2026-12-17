package ldap

import "testing"

func TestGroupName(t *testing.T) {
	for in, want := range map[string]string{
		"cn=staff,ou=groups,dc=example,dc=org": "staff",
		"cn=staff":                             "staff",
		"staff":                                "staff",
		"staff,with,commas":                    "staff,with,commas",
		"":                                     "",
	} {
		if got := groupName(in); got != want {
			t.Errorf("groupName(%q) = %q, want %q", in, got, want)
		}
	}
}
