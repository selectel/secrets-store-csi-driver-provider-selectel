// Package server implements the CSI driver provider gRPC service.
package server

import (
	"context"
	"errors"
	"log/slog"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"sigs.k8s.io/secrets-store-csi-driver/provider/v1alpha1"

	"github.com/selectel/secrets-store-csi-driver-provider-selectel/internal/config"
	"github.com/selectel/secrets-store-csi-driver-provider-selectel/internal/secrets"
	"github.com/selectel/secrets-store-csi-driver-provider-selectel/internal/version"
)

// MountFetcher reads the objects of a parsed Mount request.
type MountFetcher interface {
	Fetch(ctx context.Context, cfg config.Config) ([]secrets.Result, error)
}

// Server implements v1alpha1.CSIDriverProviderServer.
type Server struct {
	v1alpha1.UnimplementedCSIDriverProviderServer

	fetcher MountFetcher
	log     *slog.Logger
}

// New creates a Server.
func New(fetcher MountFetcher, log *slog.Logger) *Server {
	return &Server{fetcher: fetcher, log: log}
}

// Version reports the provider runtime name and version.
func (s *Server) Version(_ context.Context, req *v1alpha1.VersionRequest) (*v1alpha1.VersionResponse, error) {
	return &v1alpha1.VersionResponse{
		Version:        req.GetVersion(),
		RuntimeName:    version.RuntimeName,
		RuntimeVersion: version.Version,
	}, nil
}

// Mount reads all requested secrets and returns them as files. The driver always sends the
// full set of objects, so current_object_version is only logged.
func (s *Server) Mount(ctx context.Context, req *v1alpha1.MountRequest) (*v1alpha1.MountResponse, error) {
	cfg, err := config.Parse(req.GetAttributes(), req.GetSecrets(), req.GetPermission())
	if err != nil {
		return nil, s.fail(codes.InvalidArgument, err, "", "")
	}

	results, err := s.fetcher.Fetch(ctx, cfg)
	if err != nil {
		return nil, s.fail(fetchCode(err), err, cfg.PodNamespace, cfg.PodName)
	}

	resp := &v1alpha1.MountResponse{
		Files:         make([]*v1alpha1.File, 0, len(results)),
		ObjectVersion: make([]*v1alpha1.ObjectVersion, 0, len(results)),
	}
	keys := make([]string, 0, len(results))
	versions := make([]string, 0, len(results))
	for i, r := range results {
		resp.Files = append(resp.Files, &v1alpha1.File{Path: r.FileName, Mode: cfg.FileMode, Contents: r.Contents})
		resp.ObjectVersion = append(resp.ObjectVersion, &v1alpha1.ObjectVersion{Id: r.FileName, Version: r.Version})
		keys = append(keys, cfg.Objects[i].Key)
		versions = append(versions, r.Version)
	}

	current := make([]string, 0, len(req.GetCurrentObjectVersion()))
	for _, v := range req.GetCurrentObjectVersion() {
		current = append(current, v.GetId()+"="+v.GetVersion())
	}
	s.log.Info("mounted secrets",
		"namespace", cfg.PodNamespace, "pod", cfg.PodName,
		"keys", keys, "versions", versions, "current_object_version", current)
	return resp, nil
}

func fetchCode(err error) codes.Code {
	switch {
	case errors.Is(err, secrets.ErrInvalidConfig):
		return codes.InvalidArgument
	case errors.Is(err, secrets.ErrUnauthenticated):
		return codes.Unauthenticated
	case errors.Is(err, secrets.ErrNotFound):
		return codes.NotFound
	default:
		return codes.Internal
	}
}

// fail logs the error at warn level and returns it as a gRPC status. Errors carry no passwords,
// tokens or secret values.
func (s *Server) fail(code codes.Code, err error, namespace, pod string) error {
	s.log.Warn("mount failed", "code", code.String(), "namespace", namespace, "pod", pod, "error", err.Error())
	return status.Error(code, err.Error())
}
