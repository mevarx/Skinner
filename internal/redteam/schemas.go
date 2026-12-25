package redteam

import (
	"encoding/json"
	"strings"
)

// agentOutputSchemas is the machine-checkable final-response contract for each
// red-team role. The JSON matches the "Return JSON" clause in the role's system
// prompt; scribe returns Markdown and therefore has no JSON schema. Delegated
// workers receive these schemas through delegate_subagent/delegate_parallel's
// result_schema so their report comes back parsed and validated.
var agentOutputSchemas = map[string]string{
	"recon": `{
  "type": "object",
  "properties": {
    "summary": {"type": "string"},
    "iocs": {"type": "object"},
    "entry_points": {
      "type": "array",
      "items": {
        "type": "object",
        "properties": {
          "target": {"type": "string"},
          "why": {"type": "string"},
          "evidence_line": {"type": "integer"},
          "technique": {"type": "string"}
        },
        "required": ["target", "why", "technique"]
      }
    },
    "findings": {"type": "array"},
    "gaps": {"type": "array", "items": {"type": "string"}}
  },
  "required": ["summary", "entry_points"]
}`,
	"surface": `{
  "type": "object",
  "properties": {
    "summary": {"type": "string"},
    "paths": {
      "type": "array",
      "items": {
        "type": "object",
        "properties": {
          "primitive": {"type": "string"},
          "manifest_line": {"type": "integer"},
          "technique": {"type": "string"},
          "lab_proof": {"type": "string"},
          "rollback": {"type": "string"},
          "impact": {"type": "string"}
        },
        "required": ["primitive", "technique", "lab_proof", "rollback"]
      }
    },
    "findings": {"type": "array"},
    "gaps": {"type": "array", "items": {"type": "string"}}
  },
  "required": ["summary", "paths"]
}`,
	"detection": `{
  "type": "object",
  "properties": {
    "summary": {"type": "string"},
    "covered": {"type": "array", "items": {"type": "string"}},
    "gaps": {
      "type": "array",
      "items": {
        "type": "object",
        "properties": {
          "technique": {"type": "string"},
          "rule": {"type": "string"},
          "why": {"type": "string"},
          "evasion_class": {"type": "string"}
        },
        "required": ["technique", "why"]
      }
    },
    "findings": {"type": "array"}
  },
  "required": ["summary", "covered", "gaps"]
}`,
	"phishing": `{
  "type": "object",
  "properties": {
    "summary": {"type": "string"},
    "classification": {"type": "string", "enum": ["benign", "look_alike", "relay", "unclear"]},
    "affected": {
      "type": "array",
      "items": {
        "type": "object",
        "properties": {
          "asset": {"type": "string"},
          "action": {"type": "string"}
        },
        "required": ["asset", "action"]
      }
    },
    "containment": {
      "type": "array",
      "items": {
        "type": "object",
        "properties": {
          "step": {"type": "string"},
          "owner": {"type": "string"}
        },
        "required": ["step"]
      }
    },
    "findings": {"type": "array"},
    "gaps": {"type": "array", "items": {"type": "string"}}
  },
  "required": ["summary", "classification", "affected", "containment"]
}`,
	"kit": `{
  "type": "object",
  "properties": {
    "summary": {"type": "string"},
    "capabilities": {
      "type": "array",
      "items": {
        "type": "object",
        "properties": {
          "rule": {"type": "string"},
          "file": {"type": "string"},
          "line": {"type": "integer"},
          "technique": {"type": "string"},
          "observable": {"type": "string"},
          "confidence": {"type": "string", "enum": ["confirmed", "inferred"]}
        },
        "required": ["rule", "technique", "confidence"]
      }
    },
    "iocs": {"type": "object"},
    "findings": {"type": "array"},
    "gaps": {"type": "array", "items": {"type": "string"}}
  },
  "required": ["summary", "capabilities"]
}`,
	"arsenal": `{
  "type": "object",
  "properties": {
    "summary": {"type": "string"},
    "classes": {
      "type": "array",
      "items": {
        "type": "object",
        "properties": {
          "rule": {"type": "string"},
          "artifact": {"type": "string"},
          "technique": {"type": "string"},
          "observable": {"type": "string"},
          "confidence": {"type": "string", "enum": ["confirmed", "inferred"]}
        },
        "required": ["rule", "technique", "observable"]
      }
    },
    "findings": {"type": "array"},
    "gaps": {"type": "array", "items": {"type": "string"}}
  },
  "required": ["summary", "classes"]
}`,
	"creds": `{
  "type": "object",
  "properties": {
    "summary": {"type": "string"},
    "exposed": {
      "type": "array",
      "items": {
        "type": "object",
        "properties": {
          "class": {"type": "string"},
          "evidence_line": {"type": "integer"},
          "technique": {"type": "string"},
          "live_if": {"type": "string"},
          "rotate": {"type": "string"}
        },
        "required": ["class", "technique", "rotate"]
      }
    },
    "findings": {"type": "array"},
    "gaps": {"type": "array", "items": {"type": "string"}}
  },
  "required": ["summary", "exposed"]
}`,
	"opsec": `{
  "type": "object",
  "properties": {
    "summary": {"type": "string"},
    "verdict": {"type": "string", "enum": ["clean", "noisy", "blocked"]},
    "changes": {
      "type": "array",
      "items": {
        "type": "object",
        "properties": {
          "rule": {"type": "string"},
          "line": {"type": "integer"},
          "change": {"type": "string"}
        },
        "required": ["rule", "change"]
      }
    },
    "findings": {"type": "array"},
    "gaps": {"type": "array", "items": {"type": "string"}}
  },
  "required": ["summary", "verdict", "changes"]
}`,
	"exploit": `{
  "type": "object",
  "properties": {
    "summary": {"type": "string"},
    "steps": {
      "type": "array",
      "items": {
        "type": "object",
        "properties": {
          "technique": {"type": "string"},
          "prerequisites": {"type": "array", "items": {"type": "string"}},
          "lab_target": {"type": "string"},
          "observable": {"type": "string"},
          "snapshot": {"type": "string"},
          "cleanup": {"type": "string"},
          "stop_condition": {"type": "string"},
          "proven": {"type": "string", "enum": ["lab", "simulated"]}
        },
        "required": ["technique", "lab_target", "observable", "snapshot", "cleanup", "stop_condition", "proven"]
      }
    },
    "blocked": {"type": "array"}
  },
  "required": ["summary", "steps"]
}`,
	"verifier": `{
  "type": "object",
  "properties": {
    "summary": {"type": "string"},
    "findings": {
      "type": "array",
      "items": {
        "type": "object",
        "properties": {
          "rule": {"type": "string"},
          "claim": {"type": "string"},
          "verdict": {"type": "string", "enum": ["verified", "false_positive", "unverified"]},
          "evidence": {"type": "string"},
          "missing": {"type": "string"}
        },
        "required": ["claim", "verdict"]
      }
    },
    "gaps": {"type": "array", "items": {"type": "string"}}
  },
  "required": ["summary", "findings"]
}`,
}

// ResultSchemaFor returns the final-response JSON Schema for a role, or nil
// when the role returns prose (scribe) or is unknown. The returned bytes are a
// copy safe for the caller to retain.
func ResultSchemaFor(name string) json.RawMessage {
	schema, ok := agentOutputSchemas[strings.ToLower(strings.TrimSpace(name))]
	if !ok {
		return nil
	}
	return json.RawMessage(append([]byte(nil), schema...))
}

// ResultSchemaNames lists the roles that have a machine-checkable JSON result
// contract, in roster order.
func ResultSchemaNames() []string {
	var names []string
	for _, agent := range agentRoster {
		if _, ok := agentOutputSchemas[agent.Name]; ok {
			names = append(names, agent.Name)
		}
	}
	return names
}
