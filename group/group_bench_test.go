package group

import (
	"crypto/rand"
	"fmt"
	"testing"

	"github.com/thomas-vilte/mls-go/ciphersuite"
	"github.com/thomas-vilte/mls-go/credentials"
	"github.com/thomas-vilte/mls-go/framing"
	"github.com/thomas-vilte/mls-go/keypackages"
)

// setupBenchGroup creates a group with `count` members, calling b.Fatal on any error.
// All errors in setup are fatal — a silently broken group gives meaningless benchmark results.
func setupBenchGroup(b *testing.B, count int) (*Group, *ciphersuite.SignaturePrivateKey) {
	b.Helper()

	credWithKey, _, err := credentials.GenerateCredentialWithKey([]byte("Creator"))
	if err != nil {
		b.Fatalf("GenerateCredentialWithKey: %v", err)
	}
	kp, kpPriv, err := keypackages.Generate(credWithKey, keypackages.MLS128DHKEMP256)
	if err != nil {
		b.Fatalf("Generate: %v", err)
	}
	groupID, err := NewGroupIDRandom()
	if err != nil {
		b.Fatalf("NewGroupIDRandom: %v", err)
	}
	g, err := NewGroup(groupID, ciphersuite.MLS128DHKEMP256, kp, kpPriv)
	if err != nil {
		b.Fatalf("NewGroup: %v", err)
	}

	sigPriv := ciphersuite.NewSignaturePrivateKey(kpPriv.SignatureKey)

	if count <= 1 {
		return g, sigPriv
	}

	for i := 1; i < count; i++ {
		cred, _, err := credentials.GenerateCredentialWithKey(fmt.Appendf(nil, "Member-%d", i))
		if err != nil {
			b.Fatalf("GenerateCredentialWithKey member %d: %v", i, err)
		}
		memberKp, _, err := keypackages.Generate(cred, keypackages.MLS128DHKEMP256)
		if err != nil {
			b.Fatalf("Generate member %d: %v", i, err)
		}
		if _, err := g.AddMember(memberKp); err != nil {
			b.Fatalf("AddMember %d: %v", i, err)
		}
	}

	sc, err := g.Commit(sigPriv, sigPriv.PublicKey(), nil)
	if err != nil {
		b.Fatalf("Commit: %v", err)
	}
	if err := g.MergeCommit(sc); err != nil {
		b.Fatalf("MergeCommit: %v", err)
	}

	return g, sigPriv
}

// benchMemberKP generates a stable KeyPackage for use as the "new member" in commit benchmarks.
func benchMemberKP(b *testing.B) *keypackages.KeyPackage {
	b.Helper()
	cred, _, err := credentials.GenerateCredentialWithKey([]byte("NewMember"))
	if err != nil {
		b.Fatalf("GenerateCredentialWithKey: %v", err)
	}
	kp, _, err := keypackages.Generate(cred, keypackages.MLS128DHKEMP256)
	if err != nil {
		b.Fatalf("Generate: %v", err)
	}
	return kp
}

var benchMemberSizes = []int{2, 10, 50, 100, 500}

func BenchmarkCommit(b *testing.B) {
	for _, n := range benchMemberSizes {
		b.Run(fmt.Sprintf("members=%d", n), func(b *testing.B) {
			g, sigPriv := setupBenchGroup(b, n)
			b.ResetTimer()
			for b.Loop() {
				staged, err := g.Commit(sigPriv, sigPriv.PublicKey(), nil)
				if err != nil {
					b.Fatalf("Commit: %v", err)
				}
				if err := g.MergeCommit(staged); err != nil {
					b.Fatalf("MergeCommit: %v", err)
				}
			}
		})
	}
}

func BenchmarkAddMember(b *testing.B) {
	memberKp := benchMemberKP(b)
	g, _ := setupBenchGroup(b, 2)

	for b.Loop() {
		if _, err := g.AddMember(memberKp); err != nil {
			b.Fatalf("AddMember: %v", err)
		}
		// AddMember only stores a proposal; clear it (negligible cost, left
		// in the timed portion) so the next iteration doesn't fail
		// uniqueness validation against the same key package.
		g.proposals.Clear()
	}
}

func BenchmarkSendMessage(b *testing.B) {
	for _, n := range benchMemberSizes {
		b.Run(fmt.Sprintf("members=%d", n), func(b *testing.B) {
			g, sigPriv := setupBenchGroup(b, n)

			data := make([]byte, 1024)
			if _, err := rand.Read(data); err != nil {
				b.Fatalf("rand.Read: %v", err)
			}

			b.ResetTimer()
			for b.Loop() {
				if _, err := g.SendMessage(data, sigPriv); err != nil {
					b.Fatalf("SendMessage: %v", err)
				}
			}
		})
	}
}

// setupBenchPair creates a group with n members (the creator is leaf 0) and adds one more member who joins from a
// Welcome. It returns the creator, the creator's signature key and the joined member, which receives what the
// creator sends.
func setupBenchPair(b *testing.B, n int) (creator *Group, creatorSig *ciphersuite.SignaturePrivateKey, peer *Group) {
	b.Helper()
	creator, creatorSig = setupBenchGroup(b, n)
	cred, _, err := credentials.GenerateCredentialWithKey([]byte("BenchPeer"))
	if err != nil {
		b.Fatalf("GenerateCredentialWithKey: %v", err)
	}
	kp, kpPriv, err := keypackages.Generate(cred, keypackages.MLS128DHKEMP256)
	if err != nil {
		b.Fatalf("Generate: %v", err)
	}
	if _, err := creator.AddMember(kp); err != nil {
		b.Fatalf("AddMember: %v", err)
	}
	staged, err := creator.Commit(creatorSig, creatorSig.PublicKey(), nil)
	if err != nil {
		b.Fatalf("Commit: %v", err)
	}
	joinerSecret := staged.JoinerSecret()
	if err := creator.MergeCommit(staged); err != nil {
		b.Fatalf("MergeCommit: %v", err)
	}
	welcome, err := creator.CreateWelcomeWithOpts(
		[]*keypackages.KeyPackage{kp},
		creatorSig,
		WithJoinerSecret(joinerSecret),
		WithPSKIDs(staged.PskIDs()),
		WithPSKSecret(staged.RawPskSecret()),
		WithStagedCommit(staged),
	)
	if err != nil {
		b.Fatalf("CreateWelcomeWithOpts: %v", err)
	}
	parsed, err := UnmarshalWelcome(welcome.Marshal())
	if err != nil {
		b.Fatalf("UnmarshalWelcome: %v", err)
	}
	peer, err = JoinFromWelcome(parsed, kp, kpPriv, nil)
	if err != nil {
		b.Fatalf("JoinFromWelcome: %v", err)
	}
	return creator, creatorSig, peer
}

// BenchmarkReceiveMessage measures ReceiveMessage on a member that did not send the message. A member refuses its
// own PrivateMessage with framing.ErrOwnMessage, so the receiver is a second member that joined from a Welcome.
func BenchmarkReceiveMessage(b *testing.B) {
	for _, n := range benchMemberSizes {
		b.Run(fmt.Sprintf("members=%d", n), func(b *testing.B) {
			sender, sigPriv, receiver := setupBenchPair(b, n)

			data := make([]byte, 1024)
			if _, err := rand.Read(data); err != nil {
				b.Fatalf("rand.Read: %v", err)
			}

			for b.Loop() {
				b.StopTimer()
				// Each iteration needs a fresh ciphertext: the secret tree ratchets forward on every
				// decryption, so the same ciphertext would fail on the second iteration.
				pm, err := sender.SendMessage(data, sigPriv)
				if err != nil {
					b.Fatalf("SendMessage: %v", err)
				}
				b.StartTimer()

				if _, err := receiver.ReceiveMessage(pm, 0); err != nil {
					b.Fatalf("ReceiveMessage: %v", err)
				}
			}
		})
	}
}

func BenchmarkMarshalState(b *testing.B) {
	g, _ := setupBenchGroup(b, 10)
	b.ResetTimer()
	for b.Loop() {
		if _, err := g.MarshalState(); err != nil {
			b.Fatalf("MarshalState: %v", err)
		}
	}
}

func BenchmarkUnmarshalGroupState(b *testing.B) {
	g, _ := setupBenchGroup(b, 10)
	state, err := g.MarshalState()
	if err != nil {
		b.Fatalf("MarshalState: %v", err)
	}
	b.ResetTimer()
	for b.Loop() {
		if _, err := UnmarshalGroupState(state); err != nil {
			b.Fatalf("UnmarshalGroupState: %v", err)
		}
	}
}

func BenchmarkJoinFromWelcome(b *testing.B) {
	for _, n := range benchMemberSizes {
		b.Run(fmt.Sprintf("members=%d", n), func(b *testing.B) {
			creatorGroup, creatorSig := setupBenchGroup(b, n)

			joinerCred, _, err := credentials.GenerateCredentialWithKey([]byte("JoinerJoinBench"))
			if err != nil {
				b.Fatalf("GenerateCredentialWithKey joiner: %v", err)
			}
			joinerKP, joinerPriv, err := keypackages.Generate(joinerCred, keypackages.MLS128DHKEMP256)
			if err != nil {
				b.Fatalf("Generate joiner KP: %v", err)
			}
			if _, err := creatorGroup.AddMember(joinerKP); err != nil {
				b.Fatalf("AddMember: %v", err)
			}
			staged, err := creatorGroup.Commit(creatorSig, creatorSig.PublicKey(), nil)
			if err != nil {
				b.Fatalf("Commit: %v", err)
			}
			joinerSecret := staged.JoinerSecret()
			if err := creatorGroup.MergeCommit(staged); err != nil {
				b.Fatalf("MergeCommit: %v", err)
			}
			welcomeObj, err := creatorGroup.CreateWelcomeWithOpts(
				[]*keypackages.KeyPackage{joinerKP},
				creatorSig,
				WithJoinerSecret(joinerSecret),
				WithPSKIDs(staged.PskIDs()),
				WithPSKSecret(staged.RawPskSecret()),
				WithStagedCommit(staged),
			)
			if err != nil {
				b.Fatalf("CreateWelcomeWithOpts: %v", err)
			}
			welcomeMsg := &framing.MLSMessage{Welcome: welcomeObj.Marshal()}
			parsedWelcome, err := UnmarshalWelcome(welcomeMsg.Welcome)
			if err != nil {
				b.Fatalf("UnmarshalWelcome: %v", err)
			}

			b.ResetTimer()
			for b.Loop() {
				if _, err := JoinFromWelcome(parsedWelcome, joinerKP, joinerPriv, nil); err != nil {
					b.Fatalf("JoinFromWelcome: %v", err)
				}
			}
		})
	}
}
