package core

import "context"

type clientCertThumbprintKey struct{}

// WithClientCertThumbprint attaches the RFC 8705 x5t#S256 thumbprint of the verified TLS client
// certificate to ctx. The gateway uses it to enforce cnf.x5t#S256 token sender constraints.
func WithClientCertThumbprint(ctx context.Context, thumb string) context.Context {
	return context.WithValue(ctx, clientCertThumbprintKey{}, thumb)
}

// ClientCertThumbprint returns the client certificate thumbprint attached to ctx, or "" when absent.
func ClientCertThumbprint(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	thumb, _ := ctx.Value(clientCertThumbprintKey{}).(string)
	return thumb
}
