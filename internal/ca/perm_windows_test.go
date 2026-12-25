package ca

import (
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/windows"

	"github.com/rimtau/goproxy-mitm/internal/private"
)

// sddl trả về quyền của path ở dạng văn bản.
func sddl(t *testing.T, path string) string {
	t.Helper()
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatal(err)
	}
	return sd.String()
}

func checkOwnerOnly(t *testing.T, dir, key string) {
	t.Helper()
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	sid := user.User.Sid.String()
	for _, path := range []string{dir, key} {
		s := sddl(t, path)
		// SDDL có thể viết tắt SID của user, nên đếm số mục và so với mục được phép.
		if strings.Count(s, "(") != 1 || !strings.HasPrefix(s[strings.Index(s, "("):], "(A;") {
			t.Errorf("%s: ACL %s, want one entry for %s", path, s, sid)
		}
		if err := private.Check(path); err != nil {
			t.Error(err)
		}
	}
	if s := sddl(t, dir); !strings.HasPrefix(s, "D:P") {
		t.Errorf("%s: ACL %s still inherits from the parent", dir, s)
	}
}

func TestOpenRejectsWidePermissions(t *testing.T) {
	for _, name := range []string{"ca-key.pem", "."} {
		dir := newDir(t)
		open(t, dir)
		path := filepath.Join(dir, name)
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
		if _, _, err := Open(dir); err == nil || !strings.Contains(err.Error(), "other users") {
			t.Errorf("%s open to everyone: err = %v", name, err)
		}
	}
}

func TestDefaultDir(t *testing.T) {
	t.Setenv("LocalAppData", `C:\local`)
	t.Setenv("AppData", `C:\roaming`)
	if dir, err := DefaultDir(); err != nil || dir != `C:\local\goproxy-mitm\ca` {
		t.Errorf("DefaultDir = %q, %v", dir, err)
	}
}
