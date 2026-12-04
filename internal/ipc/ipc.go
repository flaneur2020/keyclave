package ipc

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/flaneur2020/keyclave/internal/peer"
)

// Request is a single line-delimited JSON-RPC command over control.sock.
type Request struct {
	Method string          `json:"method"`
	Params json.RawMessage `json:"params,omitempty"`
}

// Response is a single line-delimited JSON-RPC reply.
type Response struct {
	OK     bool            `json:"ok"`
	Result json.RawMessage `json:"result,omitempty"`
	Error  string          `json:"error,omitempty"`
}

// Handler executes a control RPC method.
type Handler func(ctx context.Context, method string, params json.RawMessage) (any, error)

// Server serves authenticated local control commands over a Unix domain socket.
type Server struct {
	socketPath string
	handler    Handler

	mu       sync.Mutex
	listener net.Listener
	running  bool
	cancel   context.CancelFunc
	wg       sync.WaitGroup
}

// NewServer creates a control IPC server.
func NewServer(socketPath string, handler Handler) *Server {
	return &Server{
		socketPath: socketPath,
		handler:    handler,
	}
}

// Start binds the control socket (0600) and starts serving RPC requests.
func (s *Server) Start(parentCtx context.Context) error {
	s.mu.Lock()
	if s.running {
		s.mu.Unlock()
		return nil
	}
	dir := filepath.Dir(s.socketPath)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		s.mu.Unlock()
		return err
	}
	_ = os.Chmod(dir, 0o700)

	if _, err := os.Lstat(s.socketPath); err == nil {
		if probe, err := net.DialTimeout("unix", s.socketPath, 200*time.Millisecond); err == nil {
			_ = probe.Close()
			s.mu.Unlock()
			return fmt.Errorf("control socket %s already active", s.socketPath)
		}
		_ = os.Remove(s.socketPath)
	}

	ln, err := net.Listen("unix", s.socketPath)
	if err != nil {
		s.mu.Unlock()
		return err
	}
	if err := os.Chmod(s.socketPath, 0o600); err != nil {
		_ = ln.Close()
		s.mu.Unlock()
		return err
	}

	ctx, cancel := context.WithCancel(parentCtx)
	s.listener = ln
	s.cancel = cancel
	s.running = true
	s.mu.Unlock()

	s.wg.Add(1)
	go s.acceptLoop(ln, ctx)
	return nil
}

// Stop closes the control socket and drains connections.
func (s *Server) Stop() error {
	s.mu.Lock()
	if !s.running {
		s.mu.Unlock()
		return nil
	}
	s.running = false
	ln := s.listener
	cancel := s.cancel
	s.listener = nil
	s.mu.Unlock()

	if cancel != nil {
		cancel()
	}
	var err error
	if ln != nil {
		err = ln.Close()
	}
	s.wg.Wait()
	_ = os.Remove(s.socketPath)
	return err
}

func (s *Server) acceptLoop(ln net.Listener, ctx context.Context) {
	defer s.wg.Done()
	myUID := uint32(os.Getuid())

	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		caller, credErr := peer.InspectConn(conn)
		if credErr != nil || caller.UID != myUID {
			_ = conn.Close()
			continue
		}

		s.wg.Add(1)
		go func(c net.Conn) {
			defer s.wg.Done()
			defer c.Close()
			_ = c.SetDeadline(time.Now().Add(10 * time.Second))

			scanner := bufio.NewScanner(c)
			scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)
			if !scanner.Scan() {
				return
			}
			var req Request
			if err := json.Unmarshal(scanner.Bytes(), &req); err != nil {
				writeResp(c, Response{OK: false, Error: "invalid request JSON"})
				return
			}

			res, err := s.handler(ctx, req.Method, req.Params)
			if err != nil {
				writeResp(c, Response{OK: false, Error: err.Error()})
				return
			}
			raw, err := json.Marshal(res)
			if err != nil {
				writeResp(c, Response{OK: false, Error: err.Error()})
				return
			}
			writeResp(c, Response{OK: true, Result: raw})
		}(conn)
	}
}

func writeResp(c net.Conn, r Response) {
	b, err := json.Marshal(r)
	if err != nil {
		return
	}
	b = append(b, '\n')
	_, _ = c.Write(b)
}

// Call sends a single JSON-RPC command to a running Keyclave instance via control.sock.
func Call(socketPath, method string, params any, out any) error {
	conn, err := net.DialTimeout("unix", socketPath, 2*time.Second)
	if err != nil {
		return err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))

	var rawParams json.RawMessage
	if params != nil {
		b, err := json.Marshal(params)
		if err != nil {
			return err
		}
		rawParams = b
	}
	reqBytes, err := json.Marshal(Request{Method: method, Params: rawParams})
	if err != nil {
		return err
	}
	reqBytes = append(reqBytes, '\n')
	if _, err := conn.Write(reqBytes); err != nil {
		return err
	}

	scanner := bufio.NewScanner(conn)
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	if !scanner.Scan() {
		if err := scanner.Err(); err != nil {
			return err
		}
		return errors.New("empty response from keyclave control socket")
	}
	var resp Response
	if err := json.Unmarshal(scanner.Bytes(), &resp); err != nil {
		return err
	}
	if !resp.OK {
		return errors.New(resp.Error)
	}
	if out != nil && len(resp.Result) > 0 {
		return json.Unmarshal(resp.Result, out)
	}
	return nil
}
