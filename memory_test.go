package authent

import (
	"testing"

	"github.com/tohshi/authent/internal/core"
	"github.com/tohshi/authent/internal/core/coretest"
	"github.com/tohshi/authent/store"
	"github.com/tohshi/authent/storetest"
)

func TestMemoryStore(t *testing.T) {
	coretest.Run(t, coretest.Config{NewStore: func(*testing.T) core.Store { return NewMemoryStore() }})
}

func TestMemoryStoreEphemeral(t *testing.T) {
	storetest.Run(t, func(*testing.T) store.Store { return NewMemoryStore().Ephemeral() })
}

func TestMemoryOAuth(t *testing.T) { coretest.OAuth(t, NewMemoryStore()) }
