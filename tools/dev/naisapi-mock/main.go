// Command naisapi-mock serves Nais API's Workloads.ListImages from a JSON fixture, for running
// v0s locally. On every call it reads the first fixture that exists, so new exports and edits
// apply at the next inventory sync.
//
// The fixture is a protojson ListWorkloadImagesResponse:
//
//	{"environments": [{"environment": "dev", "workloads": [{"teamSlug": "team", "name": "app", "image": "..."}]}]}
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"log/slog"
	"net"
	"os"
	"strings"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/reflection"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/encoding/protojson"

	"github.com/nais/v0s/internal/naisapi/protoapi"
)

type server struct {
	protoapi.UnimplementedWorkloadsServer
	fixtures []string
}

func (s server) ListImages(context.Context, *protoapi.ListWorkloadImagesRequest) (*protoapi.ListWorkloadImagesResponse, error) {
	path, resp, err := load(s.fixtures)
	if err != nil {
		slog.Error("loading fixture", "err", err)
		return nil, status.Error(codes.Unavailable, err.Error())
	}
	n := 0
	for _, env := range resp.GetEnvironments() {
		n += len(env.GetWorkloads())
	}
	slog.Info("ListImages", "fixture", path, "environments", len(resp.GetEnvironments()), "workloads", n)
	return resp, nil
}

// load reads the first of paths that exists.
func load(paths []string) (string, *protoapi.ListWorkloadImagesResponse, error) {
	for _, path := range paths {
		b, err := os.ReadFile(path)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return path, nil, err
		}
		resp := &protoapi.ListWorkloadImagesResponse{}
		if err := protojson.Unmarshal(b, resp); err != nil {
			return path, nil, fmt.Errorf("parsing %s: %w", path, err)
		}
		return path, resp, nil
	}
	return "", nil, fmt.Errorf("no fixture found in %s", strings.Join(paths, ", "))
}

func main() {
	addr := flag.String("addr", "localhost:3001", "listen address")
	fixture := flag.String("fixture", ".dev/workloads.json,tools/dev/example-workloads.json",
		"comma-separated protojson ListWorkloadImagesResponse files; the first that exists is served")
	flag.Parse()
	fixtures := strings.Split(*fixture, ",")

	// Fail at startup on a broken fixture rather than at the first sync.
	if _, _, err := load(fixtures); err != nil {
		slog.Error("loading fixture", "err", err)
		os.Exit(1)
	}
	lis, err := net.Listen("tcp", *addr)
	if err != nil {
		slog.Error("listening", "err", err)
		os.Exit(1)
	}
	srv := grpc.NewServer()
	protoapi.RegisterWorkloadsServer(srv, server{fixtures: fixtures})
	reflection.Register(srv)
	slog.Info("serving Nais API mock", "addr", *addr, "fixtures", *fixture)
	if err := srv.Serve(lis); err != nil {
		slog.Error("serving", "err", err)
		os.Exit(1)
	}
}
