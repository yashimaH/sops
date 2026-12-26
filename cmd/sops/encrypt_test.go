package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"filippo.io/age"
	"github.com/getsops/sops/v3"
	"github.com/getsops/sops/v3/aes"
	sopsage "github.com/getsops/sops/v3/age"
	"github.com/getsops/sops/v3/cmd/sops/codes"
	"github.com/getsops/sops/v3/cmd/sops/common"
	"github.com/getsops/sops/v3/config"
	"github.com/getsops/sops/v3/keyservice"
	"github.com/getsops/sops/v3/stores/yaml"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestEncryptDotenvComments(t *testing.T) {
	identity, err := age.GenerateX25519Identity()
	require.NoError(t, err)
	t.Setenv("SOPS_AGE_KEY", identity.String())
	services := []keyservice.KeyServiceClient{keyservice.NewLocalClient()}
	const plaintext = `# before secret
# consecutive comment
SECRET=secret
# before public
PUBLIC_unencrypted=public
OTHER=line1\nline2#value
#
# trailing comment
`

	for _, outputType := range []string{"dotenv", "dotenv_without_comment"} {
		for _, fromStdin := range []bool{false, true} {
			name := outputType + "/file"
			if fromStdin {
				name = outputType + "/stdin"
			}
			t.Run(name, func(t *testing.T) {
				plainPath := filepath.Join(t.TempDir(), ".env.plain")
				require.NoError(t, os.WriteFile(plainPath, []byte(plaintext), 0600))
				inputPath := plainPath
				if fromStdin {
					input, err := os.Open(plainPath)
					require.NoError(t, err)
					defer input.Close()
					previousStdin := os.Stdin
					os.Stdin = input
					defer func() { os.Stdin = previousStdin }()
					inputPath = ""
				}

				encryptedPath := filepath.Join(t.TempDir(), ".env.sops.env")
				storesConfig := config.NewStoresConfig()
				inputStore, err := common.DefaultStoreForPathOrFormat(storesConfig, plainPath, "dotenv")
				require.NoError(t, err)
				outputStore, err := common.DefaultStoreForPathOrFormat(storesConfig, encryptedPath, outputType)
				require.NoError(t, err)
				defaultStore := common.DefaultStoreForPath(storesConfig, encryptedPath)
				masterKey, err := sopsage.MasterKeyFromRecipient(identity.Recipient().String())
				require.NoError(t, err)

				checkEncrypted := func(encrypted []byte, expected string) {
					t.Helper()
					for _, line := range strings.Split(plaintext, "\n") {
						if strings.HasPrefix(line, "#") && line != "#" {
							if outputType == "dotenv_without_comment" {
								assert.Contains(t, string(encrypted), line+"\n")
							} else {
								assert.NotContains(t, string(encrypted), line+"\n")
							}
						}
					}
					assert.Contains(t, string(encrypted), "SECRET=ENC[AES256_GCM,")
					assert.Contains(t, string(encrypted), "OTHER=ENC[AES256_GCM,")
					if strings.Contains(expected, "PUBLIC_unencrypted=") {
						assert.Contains(t, string(encrypted), "PUBLIC_unencrypted=public\n")
					}
					tree, err := defaultStore.LoadEncryptedFile(encrypted)
					require.NoError(t, err)
					assert.Equal(t, outputType == "dotenv_without_comment", tree.Metadata.UnencryptedComments)
					require.NoError(t, os.WriteFile(encryptedPath, encrypted, 0600))
					decrypted, err := decrypt(decryptOpts{
						InputStore: defaultStore, OutputStore: defaultStore, InputPath: encryptedPath,
						Cipher: aes.NewCipher(), KeyServices: services,
					})
					require.NoError(t, err)
					assert.Equal(t, expected, string(decrypted))
				}

				encrypted, err := encrypt(encryptOpts{
					InputStore: inputStore, OutputStore: outputStore, InputPath: inputPath,
					ReadFromStdin: fromStdin, Cipher: aes.NewCipher(), KeyServices: services,
					encryptConfig: encryptConfig{
						UnencryptedSuffix: sops.DefaultUnencryptedSuffix,
						KeyGroups:         []sops.KeyGroup{{masterKey}},
					},
				})
				require.NoError(t, err)
				checkEncrypted(encrypted, plaintext)

				rotated, err := rotate(rotateOpts{
					InputStore: defaultStore, OutputStore: defaultStore, InputPath: encryptedPath,
					Cipher: aes.NewCipher(), KeyServices: services,
				})
				require.NoError(t, err)
				checkEncrypted(rotated, plaintext)

				updated, changed, err := set(setOpts{
					InputStore: defaultStore, OutputStore: defaultStore, InputPath: encryptedPath,
					Cipher: aes.NewCipher(), KeyServices: services,
					TreePath: []interface{}{"SECRET"}, Value: "updated-secret",
				})
				require.NoError(t, err)
				assert.True(t, changed)
				expected := strings.Replace(plaintext, "SECRET=secret\n", "SECRET=updated-secret\n", 1)
				checkEncrypted(updated, expected)

				removed, err := unset(unsetOpts{
					InputStore: defaultStore, OutputStore: defaultStore, InputPath: encryptedPath,
					Cipher: aes.NewCipher(), KeyServices: services,
					TreePath: []interface{}{"PUBLIC_unencrypted"},
				})
				require.NoError(t, err)
				checkEncrypted(removed, strings.Replace(expected, "PUBLIC_unencrypted=public\n", "", 1))
			})
		}
	}
}

func TestEncryptDotenvMarkedCommentSpans(t *testing.T) {
	identity, err := age.GenerateX25519Identity()
	require.NoError(t, err)
	t.Setenv("SOPS_AGE_KEY", identity.String())
	services := []keyservice.KeyServiceClient{keyservice.NewLocalClient()}

	const plaintext = `# サーバーの IP アドレス
# ** ここの行を暗号化対象にしてほしい **
# テスト用に 100.XXX.XXX.XXX 形式にする
# 接続先 (**100.64.12.34**) とポート (**8443**)
# ********************
TEST_SERVER_IP="ここも暗号化対象"
PUBLIC_unencrypted=visible
`

	dir := t.TempDir()
	plainPath := filepath.Join(dir, ".env.plain")
	encryptedPath := filepath.Join(dir, ".env.sops.env")
	require.NoError(t, os.WriteFile(plainPath, []byte(plaintext), 0600))

	storesConfig := config.NewStoresConfig()
	inputStore, err := common.DefaultStoreForPathOrFormat(storesConfig, plainPath, "dotenv")
	require.NoError(t, err)
	outputStore, err := common.DefaultStoreForPathOrFormat(storesConfig, encryptedPath, "dotenv_without_comment")
	require.NoError(t, err)
	defaultStore := common.DefaultStoreForPath(storesConfig, encryptedPath)
	masterKey, err := sopsage.MasterKeyFromRecipient(identity.Recipient().String())
	require.NoError(t, err)

	verifyEncrypted := func(encrypted []byte, expectedPlain string) {
		t.Helper()
		encStr := string(encrypted)
		assert.Contains(t, encStr, "# サーバーの IP アドレス\n")
		assert.Contains(t, encStr, "# テスト用に 100.XXX.XXX.XXX 形式にする\n")
		assert.Contains(t, encStr, "# ********************\n")
		assert.NotContains(t, encStr, "ここの行を暗号化対象にしてほしい")
		assert.NotContains(t, encStr, "100.64.12.34")
		assert.NotContains(t, encStr, "8443")
		assert.NotContains(t, encStr, "ここも暗号化対象")
		assert.Regexp(t, `(?m)^# \*\*ENC\[AES256_GCM,.*,type:comment\]\*\*$`, encStr)
		assert.Regexp(t, `(?m)^# 接続先 \(\*\*ENC\[AES256_GCM,.*,type:comment\]\*\*\) とポート \(\*\*ENC\[AES256_GCM,.*,type:comment\]\*\*\)$`, encStr)
		assert.Contains(t, encStr, "TEST_SERVER_IP=ENC[AES256_GCM,")
		assert.Contains(t, encStr, "PUBLIC_unencrypted=visible\n")

		require.NoError(t, os.WriteFile(encryptedPath, encrypted, 0600))
		decrypted, err := decrypt(decryptOpts{
			InputStore: defaultStore, OutputStore: defaultStore, InputPath: encryptedPath,
			Cipher: aes.NewCipher(), KeyServices: services,
		})
		require.NoError(t, err)
		assert.Equal(t, expectedPlain, string(decrypted))
	}

	encrypted, err := encrypt(encryptOpts{
		InputStore: inputStore, OutputStore: outputStore, InputPath: plainPath,
		Cipher: aes.NewCipher(), KeyServices: services,
		encryptConfig: encryptConfig{
			UnencryptedSuffix: sops.DefaultUnencryptedSuffix,
			KeyGroups:         []sops.KeyGroup{{masterKey}},
		},
	})
	require.NoError(t, err)
	verifyEncrypted(encrypted, plaintext)

	rotated, err := rotate(rotateOpts{
		InputStore: defaultStore, OutputStore: defaultStore, InputPath: encryptedPath,
		Cipher: aes.NewCipher(), KeyServices: services,
	})
	require.NoError(t, err)
	verifyEncrypted(rotated, plaintext)

	updated, changed, err := set(setOpts{
		InputStore: defaultStore, OutputStore: defaultStore, InputPath: encryptedPath,
		Cipher: aes.NewCipher(), KeyServices: services,
		TreePath: []interface{}{"TEST_SERVER_IP"}, Value: `"新しいIP"`,
	})
	require.NoError(t, err)
	assert.True(t, changed)
	expectedUpdated := strings.Replace(plaintext, `TEST_SERVER_IP="ここも暗号化対象"`, `TEST_SERVER_IP="新しいIP"`, 1)
	verifyEncrypted(updated, expectedUpdated)

	// Verify sops edit preserves unencrypted comments and re-encrypts edited '**...**' spans.
	editorScript := filepath.Join(dir, "editor.sh")
	require.NoError(t, os.WriteFile(editorScript, []byte("#!/bin/sh\nsed -i 's/ここの行を暗号化対象にしてほしい/編集後の秘匿コメント/' \"$1\"\n"), 0700))
	t.Setenv("SOPS_EDITOR", editorScript)

	edited, err := edit(editOpts{
		InputStore: defaultStore, OutputStore: defaultStore, InputPath: encryptedPath,
		Cipher: aes.NewCipher(), KeyServices: services,
	})
	require.NoError(t, err)
	assert.NotContains(t, string(edited), "編集後の秘匿コメント")
	expectedEdited := strings.Replace(expectedUpdated, "ここの行を暗号化対象にしてほしい", "編集後の秘匿コメント", 1)
	verifyEncrypted(edited, expectedEdited)
}

func TestValidateFileForEncryption(t *testing.T) {
	for _, tt := range []struct {
		name  string
		input string
		code  int
	}{
		{name: "empty", code: codes.NeedAtLeastOneDocument},
		{name: "plain single document", input: "secret: value\n"},
		{name: "plain multiple documents", input: "secret: first\n---\nsecret: second\n"},
		{name: "metadata in first document", input: "sops: {}\n---\nsecret: value\n", code: codes.FileAlreadyEncrypted},
		{name: "metadata in second document", input: "secret: value\n---\nsops: {}\n", code: codes.FileAlreadyEncrypted},
		{name: "metadata in middle document", input: "secret: first\n---\nsops: {}\n---\nsecret: last\n", code: codes.FileAlreadyEncrypted},
		{name: "metadata in last document", input: "secret: first\n---\nsecret: second\n---\nsops: {}\n", code: codes.FileAlreadyEncrypted},
		{name: "nested sops key", input: "secret: first\n---\napp:\n  sops: value\n"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			store := &yaml.Store{}
			branches, err := store.LoadPlainFile([]byte(tt.input))
			require.NoError(t, err)
			userErr, code := validateFileForEncryption(store, branches)
			assert.Equal(t, tt.code, code)
			switch tt.code {
			case codes.FileAlreadyEncrypted:
				assert.IsType(t, &fileAlreadyEncryptedError{}, userErr)
			case codes.NeedAtLeastOneDocument:
				assert.IsType(t, &needAtLeastOneDocument{}, userErr)
			default:
				assert.Nil(t, userErr)
			}
		})
	}
}
