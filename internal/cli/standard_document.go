package cli

import (
	"context"
	"path/filepath"

	"go.yaml.in/yaml/v3"

	nboot "github.com/gatework/netops/v2/bootstrap"
	"github.com/gatework/netops/v2/evidence"

	"github.com/gatework/baseline/internal/bootstrap"
)

// A formal standard can be referenced by path or embedded in baseline.yml.
// In the latter case only the policy node is replaced. The original file is
// retained byte-for-byte before publication in either case.
type standardDocument struct {
	settings         nboot.SettingsFile
	path             string
	original, policy []byte
	inline           bool
}

func (a *app) standardSource(ctx context.Context, cfg bootstrap.Config, expected evidence.Digest) (standardDocument, error) {
	var src standardDocument
	layout := a.runtimeEnv()
	doc, err := layout.ReadSettings(ctx, "", false)
	if err != nil {
		return src, err
	}
	if doc.Path != "" && doc.Path != layout.ConfigPath() {
		return src, usageError("正式标准必须使用当前环境的 baseline.yml")
	}
	if layout.Managed() && layout.EnvironmentDir("") != layout.EnvironmentDir(cfg.Environment) {
		return src, usageError("所选环境与当前配置目录不一致")
	}
	reloaded, err := bootstrap.ParseSettings(doc, layout)
	if err != nil {
		return src, err
	}
	if reloaded.Policy.Path != cfg.Policy.Path || (reloaded.Environment != "" && reloaded.Environment != cfg.Environment) {
		return src, usageError("当前配置与所选环境不一致")
	}
	src.settings = doc
	if cfg.Policy.Path != "" {
		src.path = cfg.Policy.Path
		if err := nboot.CheckManagedPath(layout.ConfigDir(), src.path); err != nil {
			return src, err
		}
		src.original, _, err = nboot.ReadFile(ctx, src.path, false)
		if err != nil {
			return src, err
		}
		src.policy = src.original
	} else {
		src.path = layout.ConfigPath()
		src.inline = true
		src.original = doc.Body
		src.policy = reloaded.Policy.Inline
		if src.policy == nil {
			src.policy = []byte("layers: []\n")
		}
	}
	if evidence.DigestOf(src.policy) != expected {
		return src, usageError("正式标准在读取期间已变化，请重新试算")
	}
	return src, nil
}

func (s standardDocument) identity() evidence.Digest {
	return evidence.NewHasher("baseline/standard-source/v1").String("settings", string(evidence.DigestOf(s.settings.Body))).
		String("policy", string(evidence.DigestOf(s.policy))).Bool("inline", s.inline).Sum()
}

func (s standardDocument) prepare(body []byte) (file, policy []byte, err error) {
	if len(body) > nboot.MaxFileBytes {
		return nil, nil, usageError("候选标准超出配置文件大小上限")
	}
	if !s.inline {
		return body, body, nil
	}
	var doc, child yaml.Node
	original := s.original
	if len(original) == 0 {
		original = []byte("{}")
	}
	if yaml.Unmarshal(original, &doc) != nil || len(doc.Content) != 1 || doc.Content[0].Kind != yaml.MappingNode ||
		yaml.Unmarshal(body, &child) != nil || len(child.Content) != 1 {
		return nil, nil, usageError("无法替换内联策略，请核对 baseline.yml")
	}
	root := doc.Content[0]
	root.Style = 0
	found := false
	for i := 0; i < len(root.Content); i += 2 {
		if root.Content[i].Value == "policy" {
			if root.Content[i+1].Anchor != "" || root.Content[i+1].Kind == yaml.AliasNode {
				return nil, nil, usageError("内联策略包含共享锚点，请改用独立声明")
			}
			root.Content[i+1] = child.Content[0]
			found = true
		}
	}
	if !found {
		root.Content = append(root.Content, &yaml.Node{Kind: yaml.ScalarNode, Value: "policy"}, child.Content[0])
	}
	file, err = yaml.Marshal(&doc)
	if err != nil || len(file) > nboot.MaxFileBytes {
		return nil, nil, usageError("内联标准无法写入或超出大小上限")
	}
	policy, err = inlineStandard(file)
	return file, policy, err
}

func inlineStandard(body []byte) ([]byte, error) {
	var cfg bootstrap.Config
	if nboot.DecodeYAML(body, &cfg) != nil || cfg.Policy.Path != "" {
		return nil, usageError("无法核对内联策略")
	}
	if cfg.Policy.Inline == nil {
		return []byte("layers: []\n"), nil
	}
	return cfg.Policy.Inline, nil
}

func (s standardDocument) writable(layout nboot.Env) error {
	if !layout.Managed() {
		return usageError("正式发布仅支持 Gatework v4 的独立环境配置目录")
	}
	if s.settings.Path == "" {
		return usageError("当前环境缺少 baseline.yml，请先运行 netops settings init")
	}
	if err := nboot.CheckManagedPath(layout.ConfigDir(), s.path); err != nil {
		return err
	}
	if !s.inline && filepath.Clean(s.path) == filepath.Clean(s.settings.Path) {
		return usageError("配置文件不能引用自身作为策略")
	}
	return nil
}
