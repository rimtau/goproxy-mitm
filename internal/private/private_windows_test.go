package private

import (
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

func permissions(t *testing.T, path string) string {
	t.Helper()
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatal(err)
	}
	return sd.String()
}

// checkOwnerOnly đòi đúng một mục cho phép và không kế thừa từ thư mục cha.
func checkOwnerOnly(t *testing.T, path string) {
	t.Helper()
	s := permissions(t, path)
	if !strings.HasPrefix(s, "D:P") || strings.Count(s, "(") != 1 || !strings.Contains(s, "(A;;FA;;;") {
		t.Errorf("%s: ACL %s", path, s)
	}
	if err := Check(path); err != nil {
		t.Error(err)
	}
}

func widen(t *testing.T, path string) string {
	t.Helper()
	sd, err := windows.SecurityDescriptorFromString("D:P(A;;FA;;;WD)")
	if err != nil {
		t.Fatal(err)
	}
	acl, _, err := sd.DACL()
	if err != nil {
		t.Fatal(err)
	}
	if err := windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, acl, nil); err != nil {
		t.Fatal(err)
	}
	return permissions(t, path)
}
