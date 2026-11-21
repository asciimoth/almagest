package tunnodes

import (
	"fmt"
	"strings"

	"github.com/asciimoth/formular"
	"github.com/asciimoth/gonnect/sysnet"
)

func (n *defaultTunNode) updateLabel() error {
	if !n.on {
		return n.SetLabel("disabled")
	}
	if n.formError != "" {
		return n.SetLabel("invalid config")
	}
	if n.runtimeError != "" {
		return n.SetLabel("error")
	}
	if n.dtun == nil || !TunIsReady(n.dtun) {
		return n.SetLabel("idle")
	}
	return n.SetLabel("ready")
}

func (n *defaultTunNode) sendMenuSnapshot() {
	sendNodeMenuSnapshot(n.W, n.ID, false, n.menuBlocks()...)
}

func (n *defaultTunNode) sendForcedMenuSnapshot() {
	sendNodeMenuSnapshot(n.W, n.ID, true, n.menuBlocks()...)
}

func (n *defaultTunNode) menuBlocks() []formular.Block {
	return []formular.Block{n.effectiveBlock(), n.configBlock()}
}

func (n *defaultTunNode) sendEffectiveBlock() {
	sendNodeBlockSnapshot(n.W, n.ID, n.effectiveBlock())
}

func (n *defaultTunNode) effectiveBlock() formular.Block {
	opts := n.effectiveDefaultTunOpts()
	if n.hasEffective {
		opts = n.effective.Copy()
	}
	return formular.Block{ID: "effective", Order: 0, Generation: 1, Items: []formular.Item{
		readonlyTextField("name", "Name", opts.Name),
		readonlyStringListField("tunAddrs", "TUN addrs", opts.TunAddrs),
		readonlyStringListField("tunRoutes", "TUN routes", opts.TunRoutes),
		readonlyIntField("mtu", "MTU", opts.MTU),
		readonlyTextField("dnsIP", "DNS IP", opts.DnsIP),
		readonlyBoolField("strict", "Strict routing", opts.Strict),
		readonlyMultilineTextField("exclude", "Exclude", defaultTunRulesText(opts.Exclude)),
		readonlyMultilineTextField("include", "Include", defaultTunRulesText(opts.Include)),
		readonlyTextField("error", "Error", n.runtimeError),
	}}
}

func (n *defaultTunNode) configBlock() formular.Block {
	statusErr := n.formError != ""
	name := configTextField("name", "Name", n.config.name, statusErr, n.formError, false)
	strict := configCheckbox("strict", "Strict routing", n.config.strict)
	exclude := defaultTunRulesField("exclude", "Exclude", n.config.exclude)
	include := defaultTunRulesField("include", "Include", n.config.include)
	if statusErr {
		exclude.Status = formular.StatusError
		exclude.StatusText = n.formError
		include.Status = formular.StatusError
		include.StatusText = n.formError
	}
	if n.System() != nil {
		report := n.System().Capabilities()
		family := defaultTunOptsFamily(n.effectiveDefaultTunOpts())
		name = applyCapabilityToMenuItem(name, systemOperation(
			report, sysnet.TargetDefaultTun, sysnet.OpCreateNamed, family,
		))
		mode := sysnet.RoutingFull
		if len(n.config.exclude) != 0 {
			mode = sysnet.RoutingExclude
		} else if len(n.config.include) != 0 {
			mode = sysnet.RoutingInclude
		}
		strict = applyCapabilityToMenuItem(strict, report.DefaultTunProfile(sysnet.RoutingProfileKey{
			Family: family, Mode: mode, Strict: true,
		}).Capability)
		exclude = applyCapabilityToMenuItem(exclude, report.DefaultTunProfile(sysnet.RoutingProfileKey{
			Family: family, Mode: sysnet.RoutingExclude, Strict: n.config.strict,
		}).Capability)
		include = applyCapabilityToMenuItem(include, report.DefaultTunProfile(sysnet.RoutingProfileKey{
			Family: family, Mode: sysnet.RoutingInclude, Strict: n.config.strict,
		}).Capability)
	}
	dnsIP := configTextField("dnsIP", "DNS IP", n.config.dnsIP, statusErr, n.formError, false)
	dnsIP.Placeholder = "192.0.2.53"
	return formular.Block{ID: "config", Order: 10, Generation: 1, Form: true, Items: []formular.Item{
		name,
		defaultTunStringListField("tunAddrs", "TUN addrs", splitDefaultTunList(n.config.tunAddrs)),
		defaultTunStringListField("tunRoutes", "TUN routes", splitDefaultTunList(n.config.tunRoutes)),
		configIntField("mtu", "MTU", n.config.mtu, statusErr, n.formError),
		dnsIP,
		strict,
		exclude,
		include,
	}}
}

func (n *defaultTunNode) sendConfigFieldStatus(msg formular.FieldValidateMessage) {
	sendNodeFieldStatus(n.W, n.ID, msg.Field, n.validateConfigField(msg))
}

func (n *defaultTunNode) validateConfigField(msg formular.FieldValidateMessage) error {
	if len(msg.Field.ElementPath) > 0 {
		return n.validateNestedConfigField(msg)
	}
	next := n.config
	switch msg.Field.FieldID {
	case "name":
		if value, ok := formular.StringValue(msg.Value); ok {
			next.name = value
		}
	case "mtu":
		if value, ok := formular.IntValue(msg.Value); ok {
			next.mtu = value
		}
	case "dnsIP":
		if value, ok := formular.StringValue(msg.Value); ok {
			next.dnsIP = value
		}
	default:
		return nil
	}
	next.normalize()
	return n.verifyDefaultTunOpts(next.defaultTunOpts())
}

func (n *defaultTunNode) validateNestedConfigField(msg formular.FieldValidateMessage) error {
	switch msg.Field.FieldID {
	case "value":
		return nil
	case "type":
		ruleType, _ := formular.StringValue(msg.Value)
		ruleType = strings.TrimSpace(ruleType)
		if ruleType == "" {
			return nil
		}
		arrayID, _, pathOK := defaultTunRuleFieldPath(msg.Field)
		if pathOK && !n.ruleTypeSupported(arrayID, ruleType) {
			return fmt.Errorf("unsupported rule type %q", ruleType)
		}
		if arrayID, elementID, ok := defaultTunRuleFieldPath(msg.Field); ok {
			n.setRuleDraftType(arrayID, elementID, ruleType)
		}
		return nil
	case "rule":
		ruleValue, _ := formular.StringValue(msg.Value)
		ruleValue = strings.TrimSpace(ruleValue)
		if ruleValue == "" {
			return nil
		}
		arrayID, elementID, ok := defaultTunRuleFieldPath(msg.Field)
		if !ok {
			return nil
		}
		ruleType, ok := n.ruleTypeByElementID(arrayID, elementID)
		if !ok || ruleType == "" || n.System() == nil {
			return nil
		}
		context, ok := n.ruleRoutingContext(arrayID)
		if !ok {
			return nil
		}
		if validationErrorForAttempt(n.System().CheckRule(
			sysnet.Rule{Type: ruleType, Rule: ruleValue}, context,
		)) == nil {
			return nil
		}
		return fmt.Errorf("invalid %s rule", ruleType)
	default:
		return nil
	}
}

func defaultTunRulesText(rules []sysnet.Rule) string {
	lines := make([]string, 0, len(rules))
	for _, rule := range rules {
		ruleType := strings.TrimSpace(rule.Type)
		ruleValue := strings.TrimSpace(rule.Rule)
		switch {
		case ruleType == "":
			if ruleValue != "" {
				lines = append(lines, ruleValue)
			}
		case ruleValue == "":
			lines = append(lines, ruleType)
		default:
			lines = append(lines, fmt.Sprintf("%s %s", ruleType, ruleValue))
		}
	}
	return strings.Join(lines, "\n")
}

func defaultTunRulesField(id, label string, rules []sysnet.Rule) formular.Item {
	return formular.Item{Type: formular.ItemField, ID: id, Label: label, Field: &formular.Field{
		Kind:      formular.FieldArray,
		Templates: []formular.ArrayTemplate{defaultTunRuleTemplate()},
		Elements:  defaultTunRuleElements(rules),
	}}
}

func defaultTunStringListField(id, label string, values []string) formular.Item {
	placeholder := "192.0.2.2/32"
	if id == "tunRoutes" {
		placeholder = "0.0.0.0/0"
	}
	template := defaultTunStringListTemplate(placeholder)
	return formular.Item{Type: formular.ItemField, ID: id, Label: label, Field: &formular.Field{
		Kind:      formular.FieldArray,
		Templates: []formular.ArrayTemplate{template},
		Elements:  defaultTunStringListElements(values, template),
	}}
}

func defaultTunStringListTemplate(placeholder string) formular.ArrayTemplate {
	return formular.ArrayTemplate{
		Name:  "value",
		Label: "Value",
		Items: []formular.Item{
			formular.TextField("value", "Value", "", formular.Validation, formular.Placeholder(placeholder)),
		},
	}
}

func defaultTunStringListElements(values []string, template formular.ArrayTemplate) []formular.ArrayElement {
	out := make([]formular.ArrayElement, 0, len(values))
	for i, value := range values {
		out = append(out, formular.InstantiateArrayTemplate(template, fmt.Sprintf("value-%d", i), map[string]any{"value": value}))
	}
	return out
}

func defaultTunRuleTemplate() formular.ArrayTemplate {
	return formular.ArrayTemplate{
		Name:  "rule",
		Label: "Rule",
		Items: []formular.Item{
			defaultTunRuleTypeField(""),
			defaultTunRuleValueField(""),
		},
	}
}

func defaultTunRuleElements(rules []sysnet.Rule) []formular.ArrayElement {
	template := defaultTunRuleTemplate()
	out := make([]formular.ArrayElement, 0, len(rules))
	for i, rule := range rules {
		out = append(out, formular.InstantiateArrayTemplate(template, fmt.Sprintf("rule-%d", i), map[string]any{"type": rule.Type, "rule": rule.Rule}))
	}
	return out
}

func defaultTunRuleTypeField(value string) formular.Item {
	return formular.TextField("type", "Type", value, formular.Validation, formular.Placeholder("app"), formular.AutocompleteConfig(formular.Autocomplete{Enabled: true}))
}

func defaultTunRuleValueField(value string) formular.Item {
	return formular.TextField("rule", "Rule", value, formular.Validation, formular.Placeholder("org.example.App"), formular.AutocompleteConfig(formular.Autocomplete{Enabled: true}))
}
