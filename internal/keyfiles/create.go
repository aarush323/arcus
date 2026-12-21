// Package keyfiles creates new key pairs for the signing utilities.
package keyfiles

import (
	"errors"
	"os"
)

// CreatePair refuses to replace either file, including a dangling symlink.
// Run in a private directory under the control of the signing key custodian.
func CreatePair(privatePath, publicPath string, private, public []byte) (err error) {
	for _, item := range []struct {
		path string
		data []byte
		mode os.FileMode
	}{
		{privatePath, private, 0600}, {publicPath, public, 0600},
	} {
		f, openErr := os.OpenFile(item.path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, item.mode) // #nosec G304 G703 -- exclusively create operator-selected output
		if openErr != nil {
			return openErr
		}
		defer func() {
			if err != nil {
				err = errors.Join(err, os.Remove(item.path))
			}
		}()
		_, err = f.Write(item.data)
		if err = errors.Join(err, f.Close()); err != nil {
			return err
		}
	}
	return nil
}
