package config

// Preset is a provider osm knows: /connect fills in its base URL, and asks only for the key (hosted) or nothing
// (a server on this machine). Every one speaks OpenAI's chat-completions API; models are listed live by /models,
// which also asks the local ones' ports, so a model started there shows up without /connect.
type Preset struct {
	Name, BaseURL string
	KeyEnv        string // the variable its key usually lives in; "" = no key (local)
	Note          string
}

var Presets = []Preset{
	{"anthropic", "https://api.anthropic.com/v1", "ANTHROPIC_API_KEY", "Claude"},
	{"openai", "https://api.openai.com/v1", "OPENAI_API_KEY", "GPT"},
	{"openrouter", "https://openrouter.ai/api/v1", "OPENROUTER_API_KEY", "has free models; key: openrouter.ai/keys"},
	{"gemini", "https://generativelanguage.googleapis.com/v1beta/openai", "GEMINI_API_KEY", "Google"},
	{"deepseek", "https://api.deepseek.com/v1", "DEEPSEEK_API_KEY", "DeepSeek"},
	{"mistral", "https://api.mistral.ai/v1", "MISTRAL_API_KEY", "Mistral"},
	{"xai", "https://api.x.ai/v1", "XAI_API_KEY", "Grok"},
	{"groq", "https://api.groq.com/openai/v1", "GROQ_API_KEY", "open models, fast"},
	{"cerebras", "https://api.cerebras.ai/v1", "CEREBRAS_API_KEY", "open models, fast"},
	{"together", "https://api.together.ai/v1", "TOGETHER_API_KEY", "open models"},
	{"fireworks", "https://api.fireworks.ai/inference/v1", "FIREWORKS_API_KEY", "open models"},
	{"local", "http://127.0.0.1:8090/v1", "", "llama.cpp llama-server (--jinja)"},
	{"local-8001", "http://127.0.0.1:8001/v1", "", "llama.cpp llama-server on 8001"},
	{"local-8080", "http://127.0.0.1:8080/v1", "", "llama.cpp llama-server's own default port"},
	{"ollama", "http://127.0.0.1:11434/v1", "", "Ollama"},
	{"lmstudio", "http://127.0.0.1:1234/v1", "", "LM Studio"},
	{"vllm", "http://127.0.0.1:8000/v1", "", "vLLM"},
}
