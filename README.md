# Security Threat Intelligence Skill

A knowledge-base skill for AI code review agents. Gives your agent deep understanding of **infostealer threats, MITRE ATT&CK techniques, and detection methodology** so it can review security tools and incident response scripts with real domain expertise.

## What This Is

A `SKILL.md` file that you drop into your AI agent's skill directory. It contains:

- **MITRE ATT&CK mapping** for infostealer-related techniques (24 techniques across 6 tactics)
- **Infostealer family profiles** (13 families: Atomic Stealer, RedLine, Lumma, Vidar, etc.)
- **Detection checklist** (P0-P3 priority levels for evaluating security tools)
- **Security tool review guidelines** (what to check when reviewing detection scripts)
- **CLI scanner references** (Semgrep, Trivy, YARA, Sigma rules)
- **Threat intelligence API references** (NVD, GitHub Advisory, OSV.dev)

## Who This Is For

- AI agents that review security code (e.g., detection scripts, incident response tools)
- Code review bots that need to evaluate security coverage against real-world threats
- Anyone building AI-assisted security workflows

## Quick Start

### Claude Code

```bash
# Copy to your skills directory
cp -r security-threat-intel ~/.claude/skills/

# Or symlink
ln -s /path/to/security-threat-intel ~/.claude/skills/security-threat-intel
```

The skill will be automatically loaded when Claude Code starts.

### Other AI Agents

Include the contents of `SKILL.md` in your agent's system prompt or knowledge base.

## What Your Agent Can Do With This

**Before** (without the skill):
> "The code looks fine. No obvious issues."

**After** (with the skill):
> "This detection script covers T1555.003 (browser credential theft) but misses T1539 (session cookie theft). The infostealer check should also verify Chrome `Cookies` DB access by non-Chrome processes. Based on the P0 checklist, the following items are missing..."

## Coverage

### MITRE ATT&CK Tactics Covered

| Tactic | Techniques |
|--------|-----------|
| Initial Access | T1566.001, T1566.002, T1189, T1204.002 |
| Execution | T1059.001, T1059.002, T1059.004, T1204.001 |
| Credential Access | T1555.001, T1555.003, T1539, T1552.001, T1056.001 |
| Collection | T1005, T1115, T1113 |
| Exfiltration | T1567.001, T1567.002, T1567.004, T1041 |
| Persistence | T1543.001, T1547.001, T1053.005, T1176 |

### Infostealer Families

**macOS:** Atomic Stealer, Poseidon, Banshee, Cuckoo, MetaStealer

**Windows:** RedLine, Raccoon v2, Vidar, Lumma, StealC, Rhadamanthys, ACR Stealer, Amatera Stealer

## Related Projects

- [infostealer-check](https://github.com/aldegad/infostealer-check) -- Detection scripts that this skill can help review

## License

MIT
