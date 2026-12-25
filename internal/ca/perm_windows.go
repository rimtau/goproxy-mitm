package ca

import (
	"fmt"
	"os"
	"unsafe"

	"golang.org/x/sys/windows"
)

// userDir là %LocalAppData%. %AppData% có thể được đồng bộ sang máy khác.
func userDir() (string, error) { return os.UserCacheDir() }

// makePrivate thay ACL của dir bằng một mục duy nhất cho user hiện tại, được các
// file bên trong kế thừa, và cắt kế thừa từ thư mục cha.
func makePrivate(dir string) error {
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return err
	}
	sd, err := windows.SecurityDescriptorFromString("D:P(A;OICI;FA;;;" + user.User.Sid.String() + ")")
	if err != nil {
		return err
	}
	acl, _, err := sd.DACL()
	if err != nil {
		return err
	}
	return windows.SetNamedSecurityInfo(dir, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, acl, nil)
}

// checkPrivate báo lỗi nếu ai ngoài user hiện tại, SYSTEM và nhóm Administrators
// có quyền trên path. Hai tài khoản sau luôn tự lấy được quyền nên không tính.
func checkPrivate(path string) error {
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return err
	}
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return fmt.Errorf("cannot read the permissions of %s: %w", path, err)
	}
	tooWide := fmt.Errorf("%s is open to other users; if you still trust this CA, leave only your own account in its permissions", path)
	acl, _, err := sd.DACL()
	if err != nil || acl == nil { // không có DACL nghĩa là ai cũng có toàn quyền
		return tooWide
	}
	for i := range uint32(acl.AceCount) {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(acl, i, &ace); err != nil {
			return fmt.Errorf("cannot read the permissions of %s: %w", path, err)
		}
		switch ace.Header.AceType {
		case windows.ACCESS_DENIED_ACE_TYPE:
			continue
		case windows.ACCESS_ALLOWED_ACE_TYPE:
		default:
			return tooWide
		}
		sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
		if !sid.Equals(user.User.Sid) && !sid.IsWellKnown(windows.WinLocalSystemSid) &&
			!sid.IsWellKnown(windows.WinBuiltinAdministratorsSid) {
			return tooWide
		}
	}
	return nil
}
