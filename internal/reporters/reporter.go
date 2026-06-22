package reporters

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/charmbracelet/lipgloss"
	"github.com/maxim/netdoctor/pkg/models"
)

var (
	styleOK           = lipgloss.NewStyle().Foreground(lipgloss.Color("42"))  // Green
	styleWarn         = lipgloss.NewStyle().Foreground(lipgloss.Color("214")) // Yellow
	styleError        = lipgloss.NewStyle().Foreground(lipgloss.Color("196")) // Red
	styleHeaderText   = lipgloss.NewStyle().Bold(true).Underline(true)
	styleDiagnosisBox = lipgloss.NewStyle().
				Border(lipgloss.RoundedBorder()).
				BorderForeground(lipgloss.Color("63")).
				Padding(0, 2).
				MarginTop(1)
	styleSubHeader = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("99"))
	styleExpertBox = lipgloss.NewStyle().
			Border(lipgloss.DoubleBorder()).
			BorderForeground(lipgloss.Color("202")).
			Padding(0, 1).
			MarginTop(1)
)

type CLIReporter struct{}

func NewCLIReporter() *CLIReporter {
	return &CLIReporter{}
}

func (r *CLIReporter) Report(ctx context.Context, state *models.NetworkState, results []models.CheckResult, diagnosis models.Diagnosis, isJSON bool, verbose bool) error {
	// We handle expert mode via verbose flag for now, or we can add a specific flag.
	// For this task, I'll check if state.Metadata["expert_mode"] == "true" or just use verbose.
	expertMode := false
	if state.Metadata != nil && state.Metadata["expert_mode"] == "true" {
		expertMode = true
	}

	if isJSON {
		resJSON := map[string]interface{}{
			"state":     state,
			"results":   results,
			"diagnosis": diagnosis,
		}
		bytes, err := json.MarshalIndent(resJSON, "", "  ")
		if err != nil {
			return err
		}
		fmt.Println(string(bytes))
		return nil
	}

	fmt.Println("\n" + styleHeaderText.Render("NETWORK DIAGNOSIS REPORT") + "\n")

	// 1. Checks Table
	for _, res := range results {
		status := styleOK.Render("[OK]")
		if res.Status == models.StatusWarn {
			status = styleWarn.Render("[WARN]")
		} else if res.Status == models.StatusError {
			status = styleError.Render("[ERROR]")
		}
		fmt.Printf("%s %-20s %s\n", status, res.Name+":", res.Message)
	}

	// 2. Expert Diagnosis
	diagContent := strings.Builder{}
	primary := diagnosis.PrimaryCause
	diagContent.WriteString("\n" + styleSubHeader.Render("PRIMARY SUSPECT:") + "\n")
	diagContent.WriteString(fmt.Sprintf("%s %s\n", lipgloss.NewStyle().Bold(true).Render("TITLE:"), primary.Title))
	diagContent.WriteString(fmt.Sprintf("%s %s\n", lipgloss.NewStyle().Bold(true).Render("ROOT CAUSE:"), primary.RootCause))
	diagContent.WriteString(fmt.Sprintf("%s %.2f\n", lipgloss.NewStyle().Bold(true).Render("CONFIDENCE:"), diagnosis.Confidence))

	diagContent.WriteString("\n" + lipgloss.NewStyle().Bold(true).Render("EXPLANATION:") + "\n")
	diagContent.WriteString(fmt.Sprintf("  %s\n", diagnosis.Explanation))

	if len(primary.FixSuggestions) > 0 {
		diagContent.WriteString("\n" + lipgloss.NewStyle().Bold(true).Render("FIX SUGGESTIONS:") + "\n")
		for _, s := range primary.FixSuggestions {
			diagContent.WriteString(fmt.Sprintf("  • %s\n", s))
		}
	}

	if len(diagnosis.SecondaryCauses) > 0 {
		diagContent.WriteString("\n" + styleSubHeader.Render("SECONDARY POSSIBILITIES:") + "\n")
		for _, sc := range diagnosis.SecondaryCauses {
			diagContent.WriteString(fmt.Sprintf("  • %s (Score: %.1f)\n", sc.Title, sc.Score))
		}
	}

	fmt.Println(styleDiagnosisBox.Render(diagContent.String()))

	// 3. Expert Mode Output
	if expertMode {
		r.reportExpertMode(state)
	} else if verbose {
		fmt.Println("\n" + styleHeaderText.Render("PLATFORM DETAILS") + "\n")
		if ifaces, ok := state.Interfaces["parsed"].(map[string][]string); ok {
			for name, ips := range ifaces {
				fmt.Printf("%-10s %v\n", name+":", ips)
			}
		}
		fmt.Printf("\n%-10s %v\n", "DNS:", state.DNS.Resolvers)
	}

	return nil
}

func (r *CLIReporter) reportExpertMode(state *models.NetworkState) {
	fmt.Println("\n" + lipgloss.NewStyle().Foreground(lipgloss.Color("202")).Bold(true).Render("=== EXPERT ANALYSIS MODE ==="))

	// 1. iptables analysis
	fmt.Println("\n" + styleSubHeader.Render("IPTABLES KEY RULES:"))
	for table, rules := range state.Firewall.TableRules {
		if len(rules) > 0 {
			fmt.Printf(" [%s table]\n", strings.ToUpper(table))
			count := 0
			for _, rule := range rules {
				if strings.Contains(rule, "REDIRECT") || strings.Contains(rule, "TPROXY") || strings.Contains(rule, "MARK") || strings.Contains(rule, "DNAT") {
					fmt.Printf("  • %s\n", rule)
					count++
				}
				if count > 10 {
					fmt.Println("  ... (truncated)")
					break
				}
			}
			if count == 0 {
				fmt.Println("  (no redirection/marking rules found)")
			}
		}
	}

	// 2. ip rule breakdown
	fmt.Println("\n" + styleSubHeader.Render("IP RULE BREAKDOWN:"))
	for _, rule := range state.Routing.Rules {
		fmt.Printf("  • %s\n", rule)
	}

	// 3. routing tables
	fmt.Println("\n" + styleSubHeader.Render("ROUTING TABLES:"))
	if len(state.Routing.CustomTables) > 0 {
		fmt.Print("  Custom Tables: ")
		for i, t := range state.Routing.CustomTables {
			if i > 0 {
				fmt.Print(", ")
			}
			fmt.Printf("%d", t)
		}
		fmt.Println()
	} else {
		fmt.Println("  Standard routing tables only (local, main, default)")
	}

	// 4. Proxy Mode
	fmt.Println("\n" + styleSubHeader.Render("DETECTED PROXY MODE:"))
	mode := "NONE / PLAIN"
	if state.Proxy.HasTPROXY && state.Proxy.HasRedirect {
		mode = "MIXED (REDIRECT + TPROXY)"
	} else if state.Proxy.HasTPROXY {
		mode = "TPROXY (Transparent Proxy)"
	} else if state.Proxy.HasRedirect {
		mode = "REDIRECT"
	}

	if len(state.VPN.Interfaces) > 0 {
		mode += fmt.Sprintf(" + TUN (%s)", strings.Join(state.VPN.Interfaces, ", "))
	}
	fmt.Printf("  %s\n", mode)

	if len(state.Proxy.InterceptPorts) > 0 {
		fmt.Printf("  Intercepting Ports: %v\n", state.Proxy.InterceptPorts)
	}

	// 5. Detected Risks
	fmt.Println("\n" + styleSubHeader.Render("DETECTED FORENSIC RISKS:"))
	risks := []string{}
	if state.Proxy.HasRedirect && state.System.IPForward {
		risks = append(risks, "HIJACK RISK: Traffic redirection with IP forwarding may hijack transit traffic")
	}
	if len(state.Routing.CustomTables) > 0 && state.Proxy.HasTPROXY {
		risks = append(risks, "LOOP RISK: Incorrect policy routing with TPROXY often causes routing loops")
	}
	if state.DNS.IsHijacked {
		risks = append(risks, "DNS HIJACK: Local DNS server (127.0.0.1) detected, traffic likely mediated by proxy")
	}

	if len(risks) > 0 {
		for _, risk := range risks {
			fmt.Printf("  %s %s\n", styleError.Render("⚠"), risk)
		}
	} else {
		fmt.Println("  (no forensic risks identified)")
	}
}
