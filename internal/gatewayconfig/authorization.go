package gatewayconfig

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"slices"
	"strings"

	"github.com/guardana/control/internal/files"
)

// AuthorizationFileKey names the file the collector's credential is read
// from, the value of the Authorization header the exporter sends.
const AuthorizationFileKey = "export.authorization_file"

// AuthorizationHeader is the header export.authorization_file sets, spelled
// as a header name of the configuration is.
const AuthorizationHeader = "Authorization"

// maxAuthorizationBytes bounds export.authorization_file, which holds one
// header value.
const maxAuthorizationBytes = 8 << 10

// The permission bits a credential file may not carry. A group bit is
// refused with the others': which accounts a group holds cannot be read from
// the files on every system, so no group can be shown to hold the plane's
// account alone.
const (
	othersAccess fs.FileMode = 0o007
	groupAccess  fs.FileMode = 0o070
)

// The refusals of the file and of what it holds. None quotes the value.
var (
	errAuthorizationLink  = errors.New("a symbolic link stands at the name; name the file itself")
	errAuthorizationEmpty = errors.New("holds no value; it holds the Authorization header's value on one line")
	errAuthorizationLine  = errors.New("holds more than one line, a control character or a character outside printable ASCII; " +
		"it holds the Authorization header's value on one line")
	errAuthorizationACL = errors.New("it carries an access control list, which may let another account read the credential " +
		"whatever its mode says; remove the list")
	errAuthorizationValue = errors.New("holds an Authorization header's value where the path of the file holding it belongs; " +
		"the value is not repeated here")
)

// authSchemes are the HTTP authentication schemes a value of
// export.authorization_file is refused for starting with: such a value is the
// credential itself, pasted where its file's path belongs.
var authSchemes = []string{"basic", "bearer", "digest", "hoba", "mutual", "negotiate", "oauth", "token", "apikey"}

// credentialPath marks the key naming the credential's file: a value that
// starts with an authentication scheme and a space is refused without being
// repeated, as filePath refuses key text.
func credentialPath[T any](f field[T]) field[T] {
	set := f.set
	f.set = func(t *T, v string) error {
		scheme, _, spaced := strings.Cut(strings.TrimLeft(v, " \t"), " ")
		if spaced && slices.Contains(authSchemes, strings.ToLower(scheme)) {
			return errAuthorizationValue
		}
		return set(t, v)
	}
	return f
}

// LoadPlane is Load for the plane that runs the configuration: it also reads
// export.authorization_file, which only the plane's account may read, so a
// reader of the configuration that is not the plane loads it with Load.
func LoadPlane(path string, environ []string) (*Config, error) {
	c, err := Load(path, environ)
	if err != nil {
		return nil, err
	}
	if err := c.readAuthorization(); err != nil {
		return nil, err
	}
	return c, nil
}

// readAuthorization sets the Authorization header from
// export.authorization_file, which is refused beside an Authorization header
// the file or the environment sets. A refusal names the file and why, never
// what it holds.
func (c *Config) readAuthorization() error {
	if c.Export.AuthorizationFile == "" {
		return nil
	}
	header := HeadersPrefix + AuthorizationHeader
	if _, set := c.Export.Headers[AuthorizationHeader]; set {
		return fmt.Errorf("%s: set, and %s sets %s too; the collector's credential comes from one of them",
			AuthorizationFileKey, c.source[header], header)
	}
	path := c.Resolve(c.Export.AuthorizationFile)
	if _, err := os.Lstat(path); err != nil {
		var pathErr *fs.PathError
		if errors.As(err, &pathErr) {
			err = pathErr.Err
		}
		return fmt.Errorf("%s: the path it names: %w; the path is not repeated here, since a credential set in its place would be",
			AuthorizationFileKey, err)
	}
	value, err := readAuthorizationFile(path)
	if err != nil {
		return fmt.Errorf("%s: %s: %w", AuthorizationFileKey, path, err)
	}
	c.Export.Headers[AuthorizationHeader] = value
	c.authorizationRead = true
	return nil
}

// readAuthorizationFile reads the one value the file at path holds, once the
// file and every entry on its path are judged as the configuration's are and
// the file is held to judgeAuthorization.
func readAuthorizationFile(path string) (string, error) {
	named, err := os.Lstat(path)
	if err != nil {
		return "", err
	}
	if named.Mode()&fs.ModeSymlink != 0 {
		return "", errAuthorizationLink
	}
	raw, _, err := readJudgedAs(path, judgeAuthorization, maxAuthorizationBytes)
	switch {
	case errors.Is(err, files.ErrTooLarge):
		return "", fmt.Errorf("over %d bytes", maxAuthorizationBytes)
	case err != nil:
		return "", err
	}
	value := strings.TrimSuffix(string(raw), "\n")
	switch {
	case strings.Trim(value, " \t") == "":
		return "", errAuthorizationEmpty
	case strings.ContainsFunc(value, func(r rune) bool { return r != '\t' && (r < ' ' || r > '~') }):
		return "", errAuthorizationLine
	}
	return value, nil
}

// judgeAuthorization refuses a credential file that is not regular, that
// its group or others may reach at all, that has a second name, that an
// account other than the plane's or root owns, or that carries an access
// control list or one the platform cannot say whether it does. The list is
// asked of the path, so the entry there is held to be the file opened.
func judgeAuthorization(path string, info fs.FileInfo) error {
	mode := info.Mode()
	perm := mode.Perm()
	switch {
	case !mode.IsRegular():
		return fmt.Errorf("%w: %s", files.ErrNotRegular, mode.Type())
	case perm&othersAccess != 0:
		return fmt.Errorf("%w: mode %04o; every other account may reach the credential, so the file takes mode 0600 or 0400",
			files.ErrMode, perm)
	case perm&groupAccess != 0:
		return fmt.Errorf("%w: mode %04o; its group may reach the credential, and which accounts a group holds cannot be read here, "+
			"so the file takes mode 0600 or 0400", files.ErrMode, perm)
	case !singleName(info):
		return errSecondName
	}
	if err := checkConfigOwner(info); err != nil {
		return err
	}
	acl, err := hasACL(path, info)
	switch {
	case err != nil:
		return fmt.Errorf("whether it carries an access control list is not known: %w", err)
	case acl:
		return errAuthorizationACL
	}
	again, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !os.SameFile(again, info) {
		return errChanged
	}
	return nil
}

// ExportHeaders is the headers the exporter sends. A configuration whose
// export.authorization_file was not read, as Load leaves it, is refused
// rather than exported without its credential.
func (c *Config) ExportHeaders() (map[string]string, error) {
	if c.Export.AuthorizationFile != "" && !c.authorizationRead {
		return nil, fmt.Errorf("%s: set, and the file was not read, so the export would carry no credential", AuthorizationFileKey)
	}
	return c.Export.Headers, nil
}

// ExportHeadersOthersMayRead names, sorted, each header under export.headers
// the configuration file sets while the file's mode lets its group or others
// read it, and returns that mode. A header the file sets is named even when
// the environment sets it again, since the file still holds it; one only the
// environment or export.authorization_file sets is not.
func (c *Config) ExportHeadersOthersMayRead() ([]string, fs.FileMode) {
	if c.read == nil || c.read.Mode().Perm()&0o044 == 0 {
		return nil, 0
	}
	var keys []string
	for _, key := range c.fileKeys {
		if strings.HasPrefix(key, HeadersPrefix) {
			keys = append(keys, key)
		}
	}
	slices.Sort(keys)
	return keys, c.read.Mode().Perm()
}
