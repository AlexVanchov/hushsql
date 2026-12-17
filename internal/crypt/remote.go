package crypt

import "errors"

// ErrNotImplemented is returned by every RemoteProvider method.
var ErrNotImplemented = errors.New("crypt: remote key provider is not implemented")

// RemoteProvider is the interface stub for a remote KMS key provider
// (SPEC §9 M5). It holds no key material.
type RemoteProvider struct {
	endpoint string
}

var (
	_ KeyProvider = (*RemoteProvider)(nil)
	_ KeyLister   = (*RemoteProvider)(nil)
)

// NewRemoteProvider returns a stub provider for endpoint.
func NewRemoteProvider(endpoint string) (*RemoteProvider, error) {
	if endpoint == "" {
		return nil, errors.New("crypt: remote key provider needs an endpoint")
	}
	return &RemoteProvider{endpoint: endpoint}, nil
}

func (p *RemoteProvider) Current() (uint32, []byte, error) { return 0, nil, ErrNotImplemented }

func (p *RemoteProvider) Key(uint32) ([]byte, error) { return nil, ErrNotImplemented }

// IDs is empty: the stub holds no keys, so nothing can be looked up.
func (p *RemoteProvider) IDs() []uint32 { return nil }
