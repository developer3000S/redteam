package mcp

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

// newTestServer returns a Server whose output is captured in buf instead of stdout.
func newTestServer() (*Server, *bytes.Buffer) {
	s := NewServer()
	buf := &bytes.Buffer{}
	s.writer = buf
	return s, buf
}

// decodeResponse parses the single JSON-RPC line the server wrote.
func decodeResponse(t *testing.T, buf *bytes.Buffer) map[string]any {
	t.Helper()
	line := strings.TrimSpace(buf.String())
	if line == "" {
		t.Fatal("server wrote no response")
	}
	var m map[string]any
	if err := json.Unmarshal([]byte(line), &m); err != nil {
		t.Fatalf("response is not valid JSON: %v (%q)", err, line)
	}
	return m
}

func TestRegisterToolAndResource(t *testing.T) {
	s := NewServer()
	s.RegisterTool(MCPTool{Name: "recon", Description: "d"})
	s.RegisterResource(MCPResource{URI: "mem://x", Name: "x"})
	if _, ok := s.tools["recon"]; !ok {
		t.Error("tool not registered")
	}
	if _, ok := s.resources["mem://x"]; !ok {
		t.Error("resource not registered")
	}
}

func TestInitialize(t *testing.T) {
	s, buf := newTestServer()
	s.handleRequest(jsonRPCRequest{JSONRPC: "2.0", ID: 1, Method: "initialize"})
	resp := decodeResponse(t, buf)
	result, _ := resp["result"].(map[string]any)
	info, _ := result["serverInfo"].(map[string]any)
	if info["name"] != "pentestswarm" {
		t.Errorf("serverInfo.name = %v, want pentestswarm", info["name"])
	}
}

func TestToolsListReturnsRegistered(t *testing.T) {
	s, buf := newTestServer()
	s.RegisterTool(MCPTool{Name: "recon", Description: "scan", InputSchema: json.RawMessage(`{"type":"object"}`)})
	s.handleRequest(jsonRPCRequest{ID: 2, Method: "tools/list"})
	resp := decodeResponse(t, buf)
	result := resp["result"].(map[string]any)
	tools := result["tools"].([]any)
	if len(tools) != 1 {
		t.Fatalf("expected 1 tool, got %d", len(tools))
	}
	if tools[0].(map[string]any)["name"] != "recon" {
		t.Errorf("tool name = %v", tools[0])
	}
}

func TestToolsCallInvokesHandler(t *testing.T) {
	s, buf := newTestServer()
	s.RegisterTool(MCPTool{
		Name: "echo",
		Handler: func(args json.RawMessage) (string, error) {
			return "pong", nil
		},
	})
	s.handleRequest(jsonRPCRequest{ID: 3, Method: "tools/call",
		Params: json.RawMessage(`{"name":"echo","arguments":{}}`)})
	resp := decodeResponse(t, buf)
	result := resp["result"].(map[string]any)
	content := result["content"].([]any)
	if content[0].(map[string]any)["text"] != "pong" {
		t.Errorf("handler result not returned: %v", result)
	}
}

func TestToolsCallUnknownTool(t *testing.T) {
	s, buf := newTestServer()
	s.handleRequest(jsonRPCRequest{ID: 4, Method: "tools/call",
		Params: json.RawMessage(`{"name":"nope","arguments":{}}`)})
	resp := decodeResponse(t, buf)
	errObj, ok := resp["error"].(map[string]any)
	if !ok {
		t.Fatalf("expected a JSON-RPC error, got %v", resp)
	}
	if errObj["code"].(float64) != -32601 {
		t.Errorf("expected method-not-found code -32601, got %v", errObj["code"])
	}
}

func TestToolsCallHandlerErrorIsReported(t *testing.T) {
	s, buf := newTestServer()
	s.RegisterTool(MCPTool{
		Name:    "boom",
		Handler: func(json.RawMessage) (string, error) { return "", errFake },
	})
	s.handleRequest(jsonRPCRequest{ID: 5, Method: "tools/call",
		Params: json.RawMessage(`{"name":"boom","arguments":{}}`)})
	resp := decodeResponse(t, buf)
	result := resp["result"].(map[string]any)
	if result["isError"] != true {
		t.Errorf("handler error should set isError, got %v", result)
	}
}

func TestToolsCallInvalidParams(t *testing.T) {
	s, buf := newTestServer()
	s.handleRequest(jsonRPCRequest{ID: 6, Method: "tools/call",
		Params: json.RawMessage(`{bad json`)})
	resp := decodeResponse(t, buf)
	errObj := resp["error"].(map[string]any)
	if errObj["code"].(float64) != -32602 {
		t.Errorf("expected invalid-params -32602, got %v", errObj["code"])
	}
}

func TestResourcesReadMissing(t *testing.T) {
	s, buf := newTestServer()
	s.handleRequest(jsonRPCRequest{ID: 7, Method: "resources/read",
		Params: json.RawMessage(`{"uri":"mem://absent"}`)})
	resp := decodeResponse(t, buf)
	if _, ok := resp["error"]; !ok {
		t.Error("reading a missing resource should error")
	}
}

func TestUnknownMethod(t *testing.T) {
	s, buf := newTestServer()
	s.handleRequest(jsonRPCRequest{ID: 8, Method: "does/not/exist"})
	resp := decodeResponse(t, buf)
	errObj := resp["error"].(map[string]any)
	if errObj["code"].(float64) != -32601 {
		t.Errorf("unknown method should be -32601, got %v", errObj["code"])
	}
}

var errFake = fakeErr("boom")

type fakeErr string

func (e fakeErr) Error() string { return string(e) }
