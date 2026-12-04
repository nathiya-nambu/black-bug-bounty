# Black Bug Bounty AI

An open-source-first, locally deployable, AI-assisted bug bounty workflow and vulnerability triage platform with fail-closed scope enforcement, auditable automation, and human-controlled testing boundaries.

## Core Principles

- **Fail-Closed Scope Enforcement:** Every target, URL, and tool execution passes deterministic policy and SSRF validation before running.
- **Zero Unrestricted Shell Execution:** AI agents never execute raw shell strings; tools run through typed, allowlisted adapters.
- **Local-First AI:** Runs offline with Ollama open-weight models; optional external APIs are disabled by default.
- **Authorized Testing Only:** Built strictly for authorized bug bounty programs and local test labs (OWASP Juice Shop / WebGoat).

## Implementation Status

| Component | Status |
|---|---|
| Architecture & ADR Contracts (Phase 0) | Implemented |
| Kali Linux & Docker Infrastructure (Phase 1) | Tested |
| Repository Structure & Security Policies (Phase 2) | Implemented |
| Docker Compose, PostgreSQL 16 & Migrations (Phase 3) | Planned |
| FastAPI Backend, Auth, Scope Engine & Agents (Phases 4-15) | Planned |
| React Dashboard & n8n Workflows (Phases 16-17) | Planned |

## Quick Commands

    make help
    make verify-phase2
