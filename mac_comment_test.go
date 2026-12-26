package sops_test

import (
	"bytes"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/getsops/sops/v3"
	"github.com/getsops/sops/v3/aes"
)

// TestMACWithCommentInSequence is a regression test for getsops/sops#2243.
//
// A comment inside a sequence is a Comment node in the plaintext tree, but
// Encrypt turns it into an ordinary (non-Comment) encrypted string whose
// metadata records that it is a comment; Decrypt restores it to a Comment.
// Encrypt excludes the comment from the MAC, so Decrypt must exclude it too,
// which requires inspecting the decrypted result's type, not the input's.
// Before the fix the MACs disagreed and decryption of any file with a comment
// inside a sequence failed with "MAC mismatch".
func TestMACWithCommentInSequence(t *testing.T) {
	branches := sops.TreeBranches{
		sops.TreeBranch{
			sops.TreeItem{
				Key: "list",
				Value: []interface{}{
					sops.Comment{Value: "commented"},
					"real",
				},
			},
		},
	}
	tree := sops.Tree{Branches: branches, Metadata: sops.Metadata{}}
	cipher := aes.NewCipher()
	key := bytes.Repeat([]byte{'k'}, 32)

	// Encrypt computes the MAC and mutates the tree in place.
	encMAC, err := tree.Encrypt(key, cipher)
	assert.NoError(t, err)

	// The sequence comment is now an encrypted string, not a Comment node.
	seq := tree.Branches[0][0].Value.([]interface{})
	_, stillComment := seq[0].(sops.Comment)
	assert.False(t, stillComment)
	assert.IsType(t, "", seq[0])

	// Decrypting the same tree must reproduce the MAC Encrypt computed...
	decMAC, err := tree.Decrypt(key, cipher)
	assert.NoError(t, err)
	assert.Equal(t, encMAC, decMAC)

	// ...and restore the sequence element to a Comment with its content.
	seq = tree.Branches[0][0].Value.([]interface{})
	comment, ok := seq[0].(sops.Comment)
	assert.True(t, ok)
	assert.Equal(t, "commented", comment.Value)
}

func TestMarkedCommentSpansAESGCMNonceAndIntegrity(t *testing.T) {
	key := bytes.Repeat([]byte{'m'}, 32)
	original := sops.TreeBranch{
		{Key: sops.Comment{Value: " **unique-secret**"}},
		{Key: sops.Comment{Value: " **same-secret**"}},
		{Key: sops.Comment{Value: " **same-secret**"}},
		{Key: sops.Comment{Value: " host=**10.0.0.1** port=**10.0.0.1**"}},
		{Key: "KEY", Value: "value"},
	}

	// Fresh encryption must generate distinct random IVs even for identical '**...**' spans.
	tree := sops.Tree{
		Metadata: sops.Metadata{UnencryptedComments: true},
		Branches: sops.TreeBranches{append(sops.TreeBranch(nil), original...)},
	}
	freshCipher := aes.NewCipher()
	encMAC, err := tree.Encrypt(key, freshCipher)
	assert.NoError(t, err)

	encUnique := tree.Branches[0][0].Key.(sops.Comment).Value
	encSame0 := tree.Branches[0][1].Key.(sops.Comment).Value
	encSame1 := tree.Branches[0][2].Key.(sops.Comment).Value
	assert.NotEqual(t, encSame0, encSame1, "identical comment spans must use distinct random IVs on initial encrypt")
	assert.Contains(t, encUnique, "**ENC[AES256_GCM,")
	assert.Contains(t, encUnique, ",type:comment]**")

	// Decrypting and re-encrypting with the same Cipher instance keeps unchanged spans stable,
	// while generating a new IV when a span's plaintext changes.
	editCipher := aes.NewCipher()
	decMAC, err := tree.Decrypt(key, editCipher)
	assert.NoError(t, err)
	assert.Equal(t, encMAC, decMAC)
	assert.Equal(t, original, tree.Branches[0])

	// Keep line 0 unchanged, modify line 1's span.
	tree.Branches[0][1].Key = sops.Comment{Value: " **updated-secret**"}
	_, err = tree.Encrypt(key, editCipher)
	assert.NoError(t, err)
	assert.Equal(t, encUnique, tree.Branches[0][0].Key.(sops.Comment).Value, "unchanged comment span should keep stashed IV")
	assert.NotEqual(t, encSame0, tree.Branches[0][1].Key.(sops.Comment).Value)

	// Tampering with ciphertext or leaving unencrypted '**...**' in an encrypted file must fail Decrypt.
	tamperedTree := sops.Tree{
		Metadata: sops.Metadata{UnencryptedComments: true},
		Branches: sops.TreeBranches{{{Key: sops.Comment{Value: " **unencrypted-leak**"}}}},
	}
	_, err = tamperedTree.Decrypt(key, aes.NewCipher())
	assert.Error(t, err)
}

// TestInlineCommentRoundTrip checks that encrypting and decrypting a comment
// keeps the information that it is on the same line as a value.
func TestInlineCommentRoundTrip(t *testing.T) {
	branches := func() sops.TreeBranches {
		return sops.TreeBranches{
			sops.TreeBranch{
				sops.TreeItem{Key: sops.Comment{Value: " above"}, Value: nil},
				sops.TreeItem{Key: sops.Comment{Value: " inline", Inline: true}, Value: nil},
				sops.TreeItem{Key: "foo", Value: "bar"},
				sops.TreeItem{Key: "map", Value: sops.TreeBranch{
					sops.TreeItem{Key: sops.Comment{Value: " nested", Inline: true}, Value: nil},
					sops.TreeItem{Key: "baz", Value: "bam"},
				}},
			},
		}
	}
	tree := sops.Tree{Branches: branches(), Metadata: sops.Metadata{}}
	cipher := aes.NewCipher()
	key := bytes.Repeat([]byte{'k'}, 32)

	_, err := tree.Encrypt(key, cipher)
	assert.NoError(t, err)
	_, err = tree.Decrypt(key, cipher)
	assert.NoError(t, err)
	assert.Equal(t, branches(), tree.Branches)
}
