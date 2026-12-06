package auth

import (
	"context"
	"testing"
)

func TestNamespaceIsolationBetweenUsers(t *testing.T) {
	nsAlice, _ := NamespaceForUser("https://idp.example.com", "alice")
	nsBob, _ := NamespaceForUser("https://idp.example.com", "bob")
	nsAliceOtherIdP, _ := NamespaceForUser("https://other-idp.example.com", "alice")

	if nsAlice == nsBob {
		t.Fatalf("alice and bob collided on namespace %s", nsAlice)
	}
	if nsAlice == nsAliceOtherIdP {
		t.Fatalf("same subject across different issuers collided on namespace %s", nsAlice)
	}
	nsAliceAgain, _ := NamespaceForUser("https://idp.example.com", "alice")
	if nsAlice != nsAliceAgain {
		t.Fatalf("namespace mapping is not deterministic: %s != %s", nsAlice, nsAliceAgain)
	}
}

func TestDevVerifier(t *testing.T) {
	v := DevVerifier{}
	id, err := v.Verify(context.Background(), "dev:alice")
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if id.Subject != "alice" || id.Namespace == "" {
		t.Fatalf("unexpected identity: %+v", id)
	}
	if _, err := v.Verify(context.Background(), "invalid-token"); err == nil {
		t.Fatal("expected error for invalid dev token")
	}
}
