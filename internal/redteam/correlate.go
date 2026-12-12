package redteam

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
)

// maxIncidents bounds correlated output so a large export cannot turn one
// hunt into an unbounded report. Candidates are ranked by severity before the
// cut, then returned in timeline order.
const maxIncidents = 100

// stageHit is one rule hit with the entity it can be pinned to. The entity is
// a validated host or source token only; the matched text is never retained.
type stageHit struct {
	line      int
	entity    string
	rule      string
	phase     string
	technique string
	severity  string
}

// reEntityField finds a key/value pair whose key may name a host or endpoint.
// The value grammar excludes quotes, whitespace, separators, and path
// characters, so a command line or a secret cannot become an entity.
var (
	reEntityField = regexp.MustCompile(`(?i)\b([a-z][a-z0-9_]{0,24})\s*[=:]\s*"?([a-z0-9][a-z0-9._:%-]*)`)
	reEntityToken = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9._:%-]{0,62}[a-z0-9])?$`)
	reAuthSuccess = regexp.MustCompile(`(?i)(\b4624\b|\baccepted (?:password|publickey)\b|\bauthentication succeeded\b|\blogon success(?:ful)?\b)`)
)

var entityKeys = map[string]struct{}{
	"computer": {}, "computername": {},
	"host": {}, "hostname": {},
	"workstation": {}, "workstationname": {},
	"src": {}, "srcip": {}, "src_ip": {},
	"source": {}, "sourceip": {}, "source_ip": {},
	"dst": {}, "dstip": {}, "dst_ip": {},
	"dest": {}, "destination": {},
	"ip": {}, "remote": {}, "remoteip": {}, "remote_ip": {},
	"target": {},
}

// lineEntity returns the first validated host or endpoint token on a line.
// Everything else on the line is ignored, and the token is lowercased so
// grouping is stable across case.
func lineEntity(line string) string {
	for _, m := range reEntityField.FindAllStringSubmatch(line, -1) {
		if _, ok := entityKeys[strings.ToLower(m[1])]; !ok {
			continue
		}
		token := strings.ToLower(strings.TrimSuffix(m[2], "."))
		if !reEntityToken.MatchString(token) || strings.Contains(token, "..") {
			continue
		}
		return token
	}
	return ""
}

func dominantEntity(counts map[string]int) string {
	best, bestCount := "", 0
	for entity, count := range counts {
		if count > bestCount || (count == bestCount && entity < best) {
			best, bestCount = entity, count
		}
	}
	return best
}

var severityRank = map[string]int{"low": 1, "medium": 2, "high": 3, "critical": 4}

var phaseContainment = map[string]string{
	"reconnaissance":       "Rate-limit or block the source and watch for a follow-on attempt.",
	"initial-access":       "Block the lure or exploit path, force re-authentication, and review what the account did next.",
	"execution":            "Quarantine the artifact, kill the process tree, and review its parent.",
	"persistence":          "Remove the persistence mechanism and verify it is gone after a reboot.",
	"privilege-escalation": "Contain the entity and audit token, service, and privilege changes.",
	"defense-evasion":      "Preserve the evasion artifact before cleanup and review what it hid.",
	"credential-access":    "Rotate every credential the entity could reach and enable credential protection.",
	"discovery":            "Review what the enumeration reached and limit the rights that made it useful.",
	"lateral-movement":     "Isolate the entity and audit every remote logon it made.",
	"collection":           "Find what was staged and where it went.",
	"command-and-control":  "Block the egress destination and isolate the beaconing entity.",
	"exfiltration":         "Cut the egress path, size the loss, and start notification.",
	"impact":               "Isolate, preserve evidence, and invoke the incident process.",
}

// correlateDetect folds flat findings into entity timelines. Two or more
// distinct phases on one entity become a single ordered incident; a single
// phase stays a finding. Output is deterministic and bounded; notes reports a
// truncation when the entity count exceeds the cap.
func correlateDetect(hits []stageHit) (incidents []Incident, notes []string) {
	groups := make(map[string][]stageHit)
	for _, h := range hits {
		if h.entity == "" {
			continue
		}
		groups[h.entity] = append(groups[h.entity], h)
	}
	entities := make([]string, 0, len(groups))
	for entity := range groups {
		entities = append(entities, entity)
	}
	sort.Strings(entities)

	candidates := make([]Incident, 0, len(entities))
	for _, entity := range entities {
		if incident, ok := buildIncident(entity, groups[entity]); ok {
			candidates = append(candidates, incident)
		}
	}

	order := func(a, b Incident) bool {
		ra, rb := severityRank[a.Severity], severityRank[b.Severity]
		if ra != rb {
			return ra > rb
		}
		if a.Line != b.Line {
			return a.Line < b.Line
		}
		return a.Entity < b.Entity
	}
	sort.SliceStable(candidates, func(i, j int) bool { return order(candidates[i], candidates[j]) })

	if len(candidates) > maxIncidents {
		candidates = candidates[:maxIncidents]
		notes = append(notes, fmt.Sprintf("incidents truncated to %d entities; narrow the evidence window for the rest", maxIncidents))
	}
	sort.SliceStable(candidates, func(i, j int) bool {
		if candidates[i].Line != candidates[j].Line {
			return candidates[i].Line < candidates[j].Line
		}
		return candidates[i].Entity < candidates[j].Entity
	})
	return candidates, notes
}

// buildIncident collapses one entity's hits into a timeline, or reports false
// when the entity never crossed more than one phase.
func buildIncident(entity string, hits []stageHit) (Incident, bool) {
	sort.SliceStable(hits, func(i, j int) bool {
		if hits[i].line != hits[j].line {
			return hits[i].line < hits[j].line
		}
		return hits[i].rule < hits[j].rule
	})

	seenRule := make(map[string]struct{}, len(hits))
	seenPhase := make(map[string]struct{}, len(hits))
	seenTechnique := make(map[string]struct{}, len(hits))
	incident := Incident{Entity: entity, Line: hits[0].line, EndLine: hits[0].line}
	var phases []string
	for _, h := range hits {
		if h.line < incident.Line {
			incident.Line = h.line
		}
		if h.line > incident.EndLine {
			incident.EndLine = h.line
		}
		if severityRank[h.severity] > severityRank[incident.Severity] {
			incident.Severity = h.severity
		}
		if _, dup := seenRule[h.rule]; !dup {
			seenRule[h.rule] = struct{}{}
			incident.Rules = append(incident.Rules, h.rule)
		}
		if _, dup := seenPhase[h.phase]; !dup {
			seenPhase[h.phase] = struct{}{}
			phases = append(phases, h.phase)
		}
		if h.technique != "" {
			if _, dup := seenTechnique[h.technique]; !dup {
				seenTechnique[h.technique] = struct{}{}
				incident.Techniques = append(incident.Techniques, h.technique)
			}
		}
	}
	if len(phases) < 2 {
		return Incident{}, false
	}

	sort.SliceStable(phases, func(i, j int) bool {
		return killChainOrder(phases[i]) < killChainOrder(phases[j])
	})
	sort.Strings(incident.Techniques)
	incident.Phases = phases
	incident.Summary = fmt.Sprintf("%d rules across %d phases: %s.",
		len(incident.Rules), len(phases), strings.Join(phases, " → "))

	furthest := phases[0]
	for _, phase := range phases[1:] {
		if killChainOrder(phase) >= killChainOrder(furthest) {
			furthest = phase
		}
	}
	incident.Containment = phaseContainment[furthest]
	if incident.Containment == "" {
		incident.Containment = "Isolate the entity, preserve the evidence, and review its activity after the first hit."
	}
	return incident, true
}

// killChainOrder places a phase on the shared engagement timeline. An
// unknown phase sorts last so it never outranks a known stage.
func killChainOrder(phase string) int {
	for i, name := range phaseOrder {
		if name == phase {
			return i
		}
	}
	return len(phaseOrder)
}

// spraySuccessRule is the one chain the burst counters can prove on their own:
// enough failures to be a spray, followed by a success on the same evidence.
var spraySuccessRule = detectionRule{
	id:          "detect-spray-success",
	severity:    "critical",
	phase:       "credential-access",
	technique:   "T1078",
	indicator:   "successful logon after a failed-logon burst",
	remediation: "Treat the account as compromised: revoke its sessions and tokens, reset the password, and review everything it did after the successful logon.",
}

// detectSpraySuccess looks for a success that follows a burst of failures. It
// reads only event shape, never a username or password value.
func detectSpraySuccess(lines []string) (successLine, firstFailure, failures int) {
	failPattern := burstRules[0].pattern
	threshold := burstRules[0].threshold
	for idx, raw := range lines {
		if failPattern.MatchString(raw) {
			if failures == 0 {
				firstFailure = idx + 1
			}
			failures++
			continue
		}
		if failures >= threshold && reAuthSuccess.MatchString(raw) {
			return idx + 1, firstFailure, failures
		}
	}
	return 0, 0, 0
}
