package llm

import (
	"context"
	"fmt"
	"strings"

	"github.com/Armur-Ai/Pentest-Swarm-AI/internal/config"
)

// NewProvider creates the appropriate LLM provider based on configuration.
func NewProvider(cfg config.OrchestratorConfig) (Provider, error) {
	return newProviderFromParams(resolvedFromOrchestrator(cfg))
}

// NewAgentProvider creates an LLM provider for a specialist agent.
// If the agent has no provider configured, it inherits from the orchestrator.
// This means with just a Claude API key, ALL agents use Claude — zero Ollama needed.
func NewAgentProvider(agentCfg config.AgentModelConfig, orchestratorCfg config.OrchestratorConfig) (Provider, error) {
	// Inherit from orchestrator if agent provider is not set
	provider := agentCfg.Provider
	if provider == "" {
		provider = orchestratorCfg.Provider
	}

	apiKey := agentCfg.APIKey
	if apiKey == "" {
		apiKey = orchestratorCfg.APIKey
	}

	model := agentCfg.Model
	if model == "" {
		model = orchestratorCfg.Model
	}

	endpoint := agentCfg.Endpoint
	if endpoint == "" {
		endpoint = orchestratorCfg.Endpoint
	}

	contextWindow := orchestratorCfg.ContextWindow
	if contextWindow <= 0 {
		contextWindow = 200000
	}

	resolved := resolvedFromOrchestrator(orchestratorCfg)
	resolved.Provider = provider
	resolved.APIKey = apiKey
	resolved.Model = model
	resolved.Endpoint = endpoint
	resolved.ContextWindow = contextWindow
	// A specialist can point at a different Bedrock account. Empty fields
	// stay inherited from the orchestrator copy above.
	if agentCfg.Region != "" {
		resolved.Region = agentCfg.Region
	}
	if agentCfg.AWSProfile != "" {
		resolved.AWSProfile = agentCfg.AWSProfile
	}
	if agentCfg.AWSAccessKeyID != "" {
		resolved.AWSAccessKeyID = agentCfg.AWSAccessKeyID
		resolved.AWSSecretAccessKey = agentCfg.AWSSecretAccessKey
		resolved.AWSSessionToken = agentCfg.AWSSessionToken
	}

	return newProviderFromParams(resolved)
}

// resolvedProviderConfig is the flattened provider selection after agent
// inheritance. Bedrock fields travel with it so NewAgentProvider does not
// drop the orchestrator's profile or keys.
type resolvedProviderConfig struct {
	Provider           string
	APIKey             string
	Model              string
	Endpoint           string
	ContextWindow      int
	Region             string
	AWSProfile         string
	AWSAccessKeyID     string
	AWSSecretAccessKey string
	AWSSessionToken    string
}

func resolvedFromOrchestrator(cfg config.OrchestratorConfig) resolvedProviderConfig {
	return resolvedProviderConfig{
		Provider:           cfg.Provider,
		APIKey:             cfg.APIKey,
		Model:              cfg.Model,
		Endpoint:           cfg.Endpoint,
		ContextWindow:      cfg.ContextWindow,
		Region:             cfg.Region,
		AWSProfile:         cfg.AWSProfile,
		AWSAccessKeyID:     cfg.AWSAccessKeyID,
		AWSSecretAccessKey: cfg.AWSSecretAccessKey,
		AWSSessionToken:    cfg.AWSSessionToken,
	}
}

func newProviderFromParams(cfg resolvedProviderConfig) (Provider, error) {
	provider := cfg.Provider
	apiKey := cfg.APIKey
	model := cfg.Model
	endpoint := cfg.Endpoint
	contextWindow := cfg.ContextWindow
	switch provider {
	case "claude":
		if apiKey == "" {
			return nil, fmt.Errorf("claude provider requires api_key — set PENTESTSWARM_ORCHESTRATOR_API_KEY or orchestrator.api_key in config.yaml")
		}
		return NewClaudeProvider(ClaudeProviderConfig{
			APIKey:        apiKey,
			Model:         model,
			ContextWindow: contextWindow,
		}), nil

	case "ollama":
		if endpoint == "" {
			endpoint = "http://localhost:11434"
		}
		return NewOllamaProvider(OllamaProviderConfig{
			Endpoint:      endpoint,
			Model:         model,
			ContextWindow: contextWindow,
		}), nil

	case "lmstudio":
		if endpoint == "" {
			endpoint = "http://localhost:1234"
		}
		return NewLMStudioProvider(LMStudioProviderConfig{
			Endpoint:      endpoint,
			Model:         model,
			ContextWindow: contextWindow,
		}), nil

	case "openai":
		// Covers OpenAI itself plus any OpenAI-API-compatible provider:
		// Together AI, DeepSeek, Moonshot/Kimi, Groq, etc. Pick via the
		// endpoint base URL; one provider implementation, many vendors.
		if apiKey == "" {
			return nil, fmt.Errorf("openai provider requires api_key — set PENTESTSWARM_ORCHESTRATOR_API_KEY or orchestrator.api_key in config.yaml")
		}
		return NewOpenAIProvider(OpenAIProviderConfig{
			APIKey:        apiKey,
			Endpoint:      endpoint,
			Model:         model,
			ContextWindow: contextWindow,
		}), nil

	case "together":
		// Together AI — hosted open-weight models (Llama, Qwen, DeepSeek,
		// Kimi) behind an OpenAI-compatible API. A convenience alias for the
		// openai provider pinned to Together's endpoint, so it's selectable
		// in the launcher and via `--provider together` without hand-wiring
		// a base URL. Key: https://api.together.xyz/settings/api-keys.
		if apiKey == "" {
			return nil, fmt.Errorf("together provider requires api_key — set PENTESTSWARM_ORCHESTRATOR_API_KEY or orchestrator.api_key in config.yaml (get a key at https://api.together.xyz/settings/api-keys)")
		}
		if endpoint == "" {
			endpoint = "https://api.together.xyz/v1"
		}
		// The default orchestrator model is a Claude model; if the user
		// picked Together but never set a Together model, fall back to a
		// model Together still serves on its serverless tier. (The former
		// default, meta-llama/Llama-3.3-70B-Instruct-Turbo, is no longer
		// serverless and now 400s — "Unable to access non-serverless model".)
		if model == "" || strings.HasPrefix(model, "claude") {
			model = "zai-org/GLM-5.3-Flash"
		}
		return NewOpenAIProvider(OpenAIProviderConfig{
			APIKey:        apiKey,
			Endpoint:      endpoint,
			Model:         model,
			ContextWindow: contextWindow,
		}), nil

	case "musespark", "meta":
		// Meta's Muse Spark (Meta Superintelligence Labs) via the Meta Model
		// API — a reasoning model with adjustable reasoning effort and a 1M-token
		// context, exposed over an OpenAI-compatible endpoint. Alias for the
		// openai provider pinned to Meta's endpoint. Key from the Meta Model API
		// dashboard (https://dev.meta.ai). US public preview at time of writing.
		if apiKey == "" {
			return nil, fmt.Errorf("musespark provider requires api_key — set PENTESTSWARM_ORCHESTRATOR_API_KEY or orchestrator.api_key in config.yaml (get a key at https://dev.meta.ai)")
		}
		if endpoint == "" {
			endpoint = "https://api.meta.ai/v1"
		}
		if model == "" || strings.HasPrefix(model, "claude") {
			model = "muse-spark-1.3"
		}
		return NewOpenAIProvider(OpenAIProviderConfig{
			APIKey:        apiKey,
			Endpoint:      endpoint,
			Model:         model,
			ContextWindow: contextWindow,
		}), nil

	case "gemini":
		// Google's first-party Generative Language API.
		// Get a key at https://aistudio.google.com/apikey.
		if apiKey == "" {
			return nil, fmt.Errorf("gemini provider requires api_key — set PENTESTSWARM_ORCHESTRATOR_API_KEY or orchestrator.api_key in config.yaml (get a key at https://aistudio.google.com/apikey)")
		}
		return NewGeminiProvider(GeminiProviderConfig{
			APIKey:        apiKey,
			Endpoint:      endpoint,
			Model:         model,
			ContextWindow: contextWindow,
		}), nil

	case "orcarouter":
		// OrcaRouter — an OpenAI-API-compatible gateway that fronts many
		// frontier models (Claude, GPT, …) on a single endpoint, with
		// gateway-level zero-trust security for AI agents. Get a key at
		// https://www.orcarouter.ai. We reuse the OpenAI wire protocol and
		// pin a fixed tool-calling-capable model by default: the swarm's
		// orchestrator relies on native function calling, and routing to an
		// unpinned "auto" pool could land on a model without tool support.
		if apiKey == "" {
			return nil, fmt.Errorf("orcarouter provider requires api_key — get one at https://www.orcarouter.ai and set PENTESTSWARM_ORCHESTRATOR_API_KEY or orchestrator.api_key in config.yaml")
		}
		if endpoint == "" {
			endpoint = "https://api.orcarouter.ai/v1"
		}
		if model == "" {
			model = "openai/gpt-5.5"
		}
		return NewOpenAIProvider(OpenAIProviderConfig{
			APIKey:        apiKey,
			Endpoint:      endpoint,
			Model:         model,
			ContextWindow: contextWindow,
		}), nil

	case "openrouter":
		// OpenRouter — an OpenAI-API-compatible gateway fronting 400+ models
		// from 60+ providers on a single endpoint and one API key, with
		// automatic provider-level fallback when a backend is down. We reuse
		// the OpenAI wire protocol; the swarm relies on native function
		// calling, so the default model is a tool-calling-capable one
		// (DeepSeek V4.1 Flash — cheap, 1M context, agentic). Point --model,
		// or a per-agent model in config, at any OpenRouter slug to mix
		// models across roles (see openrouterModelFor). Key:
		// https://openrouter.ai/keys.
		if apiKey == "" {
			return nil, fmt.Errorf("openrouter provider requires api_key — get one at https://openrouter.ai/keys and set PENTESTSWARM_ORCHESTRATOR_API_KEY or orchestrator.api_key in config.yaml")
		}
		if endpoint == "" {
			endpoint = "https://openrouter.ai/api/v1"
		}
		if model == "" || strings.HasPrefix(model, "claude") {
			model = "deepseek/deepseek-v4.1-flash"
		}
		return NewOpenAIProvider(OpenAIProviderConfig{
			APIKey:        apiKey,
			Endpoint:      endpoint,
			Model:         model,
			ContextWindow: contextWindow,
		}), nil

	case "bedrock":
		// AWS Bedrock via the model-agnostic Converse API. Any model ID
		// or inference profile the account can invoke (GLM, Claude,
		// Llama, Nova, …). Auth is an AWS profile or access keys, not
		// an API key. The model must be an explicit Bedrock id, supplied
		// via --model or orchestrator.model — the Claude default is not one.
		if model == "" || strings.HasPrefix(model, "claude") {
			return nil, fmt.Errorf("bedrock provider requires an explicit model — pass --model (for example --model zai.glm-5) or set orchestrator.model to a Bedrock model ID or inference profile")
		}
		if cfg.Region == "" {
			cfg.Region = "us-east-1"
		}
		return NewBedrockProvider(BedrockProviderConfig{
			Model:              model,
			Region:             cfg.Region,
			AWSProfile:         cfg.AWSProfile,
			AWSAccessKeyID:     cfg.AWSAccessKeyID,
			AWSSecretAccessKey: cfg.AWSSecretAccessKey,
			AWSSessionToken:    cfg.AWSSessionToken,
			ContextWindow:      contextWindow,
		}), nil

	default:
		return nil, fmt.Errorf("unknown provider %q — use claude, together, openrouter, musespark, openai, gemini, ollama, lmstudio, orcarouter, or bedrock", provider)
	}
}

// ValidateProvider verifies a provider is reachable and meets minimum requirements.
func ValidateProvider(ctx context.Context, p Provider) error {
	if err := p.HealthCheck(ctx); err != nil {
		return fmt.Errorf("provider health check failed: %w", err)
	}

	if p.ContextWindow() < 32000 {
		return fmt.Errorf("provider context window (%d) is below minimum 32,000 tokens", p.ContextWindow())
	}

	return nil
}
