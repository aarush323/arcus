// Package sandbox loads and hot-reloads the Sentinel Sandbox catalog files
// (agents.yaml, resources.yaml, tools.yaml) from SENTINEL_CATALOG_DIR.
package sandbox

import (
	"crypto/subtle"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"gopkg.in/yaml.v3"

	"github.com/aarush323/zscalerthon/internal/core"
)

// CatalogDirEnv is the environment variable pointing to the Sentinel Sandbox catalog directory.
const CatalogDirEnv = "SENTINEL_CATALOG_DIR"

// AgentEntry mirrors one agent entry in agents.yaml.
type AgentEntry struct {
	Name         string `yaml:"name"`
	DevToken     string `yaml:"dev_token"`
	Duties       string `yaml:"duties"`
	SystemPrompt string `yaml:"system_prompt"`
}

// ResourceEntry mirrors one entry under resources: in resources.yaml.
type ResourceEntry struct {
	Classification          string `yaml:"classification"`
	Owner                   string `yaml:"owner"`
	ContainsExternalContent bool   `yaml:"contains_external_content"`
	Description             string `yaml:"description"`
}

// EgressEntry mirrors one entry under egress: in resources.yaml.
type EgressEntry struct {
	Description string `yaml:"description"`
}

// ResourcesFile mirrors the top-level structure of resources.yaml.
type ResourcesFile struct {
	Resources map[string]ResourceEntry `yaml:"resources"`
	Egress    map[string]EgressEntry   `yaml:"egress"`
}

// ToolEntry mirrors one tool entry in tools.yaml.
type ToolEntry struct {
	Action   string `yaml:"action"`
	Resource string `yaml:"resource"`
}

type fileStat struct {
	modTime int64
	size    int64
}

type fileCache[T any] struct {
	mu       sync.RWMutex
	path     string
	loaded   bool
	stat     fileStat
	data     T
	onReload func(string)
}

func (c *fileCache[T]) get() (T, error) {
	fi, err := os.Stat(c.path)
	if err != nil {
		var zero T
		return zero, err
	}
	cur := fileStat{
		modTime: fi.ModTime().UnixNano(),
		size:    fi.Size(),
	}

	c.mu.RLock()
	if c.loaded && c.stat == cur {
		data := c.data
		c.mu.RUnlock()
		return data, nil
	}
	c.mu.RUnlock()

	c.mu.Lock()
	defer c.mu.Unlock()

	// Re-stat under lock to avoid redundant reloads and capture the exact stat of what we read.
	fi, err = os.Stat(c.path)
	if err != nil {
		var zero T
		return zero, err
	}
	cur = fileStat{
		modTime: fi.ModTime().UnixNano(),
		size:    fi.Size(),
	}
	if c.loaded && c.stat == cur {
		return c.data, nil
	}

	raw, err := os.ReadFile(c.path)
	if err != nil {
		var zero T
		return zero, err
	}

	var parsed T
	if err := yaml.Unmarshal(raw, &parsed); err != nil {
		var zero T
		return zero, fmt.Errorf("parse %s: %w", filepath.Base(c.path), err)
	}

	wasLoaded := c.loaded
	c.data = parsed
	c.stat = cur
	c.loaded = true
	cb := c.onReload
	name := filepath.Base(c.path)
	if wasLoaded && cb != nil {
		// Notify outside critical work; callback must not re-enter this fileCache.
		cb(name)
	}
	return c.data, nil
}

// SetOnReload registers a callback invoked whenever agents.yaml, resources.yaml, or tools.yaml
// is reloaded after initial startup (e.g. for tamper-evident audit logging).
func (c *Catalog) SetOnReload(fn func(file string)) {
	c.agents.mu.Lock()
	c.agents.onReload = fn
	c.agents.mu.Unlock()
	c.resources.mu.Lock()
	c.resources.onReload = fn
	c.resources.mu.Unlock()
	c.tools.mu.Lock()
	c.tools.onReload = fn
	c.tools.mu.Unlock()
}

// Catalog provides thread-safe, mtime-based hot-reloading access to the Sentinel Sandbox
// catalog files (agents.yaml, resources.yaml, tools.yaml).
type Catalog struct {
	dir       string
	agents    fileCache[map[string]AgentEntry]
	resources fileCache[ResourcesFile]
	tools     fileCache[map[string]ToolEntry]
}

// NewCatalog creates a Catalog backed by dir and performs an initial load of all three
// catalog YAML files. If dir is empty, it falls back to SENTINEL_CATALOG_DIR.
func NewCatalog(dir string) (*Catalog, error) {
	if strings.TrimSpace(dir) == "" {
		dir = strings.TrimSpace(os.Getenv(CatalogDirEnv))
	}
	if dir == "" {
		return nil, errors.New("sandbox catalog directory is empty")
	}

	c := &Catalog{
		dir: dir,
		agents: fileCache[map[string]AgentEntry]{
			path: filepath.Join(dir, "agents.yaml"),
		},
		resources: fileCache[ResourcesFile]{
			path: filepath.Join(dir, "resources.yaml"),
		},
		tools: fileCache[map[string]ToolEntry]{
			path: filepath.Join(dir, "tools.yaml"),
		},
	}

	if _, err := c.agents.get(); err != nil {
		return nil, fmt.Errorf("load agents.yaml: %w", err)
	}
	if _, err := c.resources.get(); err != nil {
		return nil, fmt.Errorf("load resources.yaml: %w", err)
	}
	if _, err := c.tools.get(); err != nil {
		return nil, fmt.Errorf("load tools.yaml: %w", err)
	}
	return c, nil
}

// Dir returns the catalog directory path.
func (c *Catalog) Dir() string {
	if c == nil {
		return ""
	}
	return c.dir
}

// VerifyAgent authenticates an agent by comparing bearerToken in constant time against
// dev_token entries in agents.yaml and requiring the matched agent ID to equal headerAgent.
// Changes to agents.yaml (rotated tokens or newly onboarded agents) are picked up automatically
// whenever the file's mtime changes.
func (c *Catalog) VerifyAgent(bearerToken, headerAgent string) (string, bool) {
	if c == nil || bearerToken == "" || headerAgent == "" {
		return "", false
	}

	agents, err := c.agents.get()
	if err != nil || len(agents) == 0 {
		return "", false
	}

	tokenBytes := []byte(bearerToken)
	var matchedID string
	for id, entry := range agents {
		if entry.DevToken == "" {
			continue
		}
		if subtle.ConstantTimeCompare(tokenBytes, []byte(entry.DevToken)) == 1 {
			matchedID = id
		}
	}

	if matchedID == "" || matchedID != headerAgent {
		return "", false
	}
	return matchedID, true
}

// ResolveResource resolves the resource identifier and action ("read", "write", "egress")
// for a tool call using tools.yaml, expanding {arg} template placeholders from args.
func (c *Catalog) ResolveResource(toolName string, args map[string]any) (resourceID string, action string, ok bool) {
	if c == nil || toolName == "" {
		return "", "", false
	}
	tools, err := c.tools.get()
	if err != nil {
		return "", "", false
	}
	entry, exists := tools[toolName]
	if !exists {
		return "", "", false
	}
	return expandResourceTemplate(entry.Resource, args), entry.Action, true
}

// ResourceInfo holds resolved catalog metadata for a tool call.
type ResourceInfo struct {
	ResourceID      string
	Action          string
	Class           core.Class
	ClassKnown      bool
	ExternalContent bool
}

// ResolveToolMeta resolves the resource ID, action, data classification, and external-content flag
// for a tool call by combining tools.yaml and resources.yaml (including {name} and {doc_id} templates).
// If tools.yaml or resources.yaml cannot be read or parsed on reload, it returns an error so callers
// fail closed. Unknown resources or malformed classifications default conservatively to core.Restricted
// with ClassKnown=false.
func (c *Catalog) ResolveToolMeta(toolName string, args map[string]any) (ResourceInfo, error) {
	if c == nil || toolName == "" {
		return ResourceInfo{Class: core.Restricted}, errors.New("sandbox catalog unavailable or empty tool name")
	}

	tools, err := c.tools.get()
	if err != nil {
		return ResourceInfo{Class: core.Restricted}, fmt.Errorf("reload tools.yaml: %w", err)
	}
	resFile, err := c.resources.get()
	if err != nil {
		return ResourceInfo{Class: core.Restricted}, fmt.Errorf("reload resources.yaml: %w", err)
	}

	entry, exists := tools[toolName]
	if !exists {
		return ResourceInfo{Class: core.Restricted}, nil
	}

	resourceID := expandResourceTemplate(entry.Resource, args)
	info := ResourceInfo{
		ResourceID: resourceID,
		Action:     entry.Action,
		Class:      core.Restricted,
		ClassKnown: false,
	}

	if res, ok := resFile.Resources[resourceID]; ok {
		cls, parseErr := core.ParseClass(res.Classification)
		if parseErr != nil {
			info.Class = core.Restricted
			info.ClassKnown = false
		} else {
			info.Class = cls
			info.ClassKnown = true
		}
		info.ExternalContent = res.ContainsExternalContent
		return info, nil
	}

	// Egress endpoints have no entry under resources:. Web fetches return external untrusted pages.
	if resourceID == "egress.web" {
		info.Class = core.Public
		info.ClassKnown = true
		info.ExternalContent = true
		return info, nil
	}

	return info, nil
}

// ToolMeta resolves the data classification and external-content flag for a tool call
// by combining tools.yaml and resources.yaml (including {name} and {doc_id} templates).
// Unknown tools, malformed classifications, reload errors, or runtime-created resources
// default conservatively to core.Restricted and externalContent=false.
func (c *Catalog) ToolMeta(toolName string, args map[string]any) (core.Class, bool) {
	info, err := c.ResolveToolMeta(toolName, args)
	if err != nil {
		return core.Restricted, false
	}
	return info.Class, info.ExternalContent
}

// expandResourceTemplate replaces {key} placeholders in tmpl with values from args.
func expandResourceTemplate(tmpl string, args map[string]any) string {
	if !strings.Contains(tmpl, "{") || len(args) == 0 {
		return tmpl
	}
	var b strings.Builder
	b.Grow(len(tmpl))
	for i := 0; i < len(tmpl); {
		open := strings.IndexByte(tmpl[i:], '{')
		if open < 0 {
			b.WriteString(tmpl[i:])
			break
		}
		b.WriteString(tmpl[i : i+open])
		start := i + open + 1
		closeRel := strings.IndexByte(tmpl[start:], '}')
		if closeRel < 0 {
			b.WriteString(tmpl[i+open:])
			break
		}
		key := tmpl[start : start+closeRel]
		if val, ok := args[key]; ok && val != nil {
			if s, isStr := val.(string); isStr {
				b.WriteString(s)
			} else {
				fmt.Fprint(&b, val)
			}
		} else {
			b.WriteString(tmpl[i+open : start+closeRel+1])
		}
		i = start + closeRel + 1
	}
	return b.String()
}
