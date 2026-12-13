# `scripts/log_analyzer.py` — Analisador e Sanitizador Offline de Logs

Utilitário em **Python 3 (biblioteca padrão, sem dependências externas)** criado para organizar, sanitizar e resumir arquivos de log existentes de um laboratório educacional de auditoria de autenticação.

---

## Garantias de Segurança

- **100% Offline:** lê exclusivamente arquivos locais fornecidos em `--input`. Não utiliza `subprocess`, `socket`, `urllib` ou qualquer comunicação de rede.
- **Não executa ataques:** não invoca o Medusa, Nmap, Enum4linux ou qualquer cliente de autenticação.
- **Sanitização automática:** substitui automaticamente por `[REDACTED]` campos de senha (`Password:`), cookies (`PHPSESSID`, `JSESSIONID`, `Cookie`, `Set-Cookie`), cabeçalhos `Authorization`/`Bearer` e tokens anti-CSRF (`user_token`, `csrf_token`).
- **Validação independente por padrão:** qualquer evento `[SUCCESS]` do Medusa é classificado como `PENDENTE_VALIDACAO_INDEPENDENTE` (ou `SUSPEITA_FALSO_POSITIVO` quando detectados padrões anômalos como múltiplos sucessos para o mesmo usuário ou sessão *guest*).

---

## Formatos de Entrada Suportados

A detecção do formato é automática por conteúdo e extensão (`.log`, `.txt`, `.nmap`, `.out`):

1. **Medusa 2.3:** extrai ocorrências `ACCOUNT FOUND`, módulo, host, usuário, erros (`ERROR`/`WARNING`) e aplica heurísticas de detecção de falsos positivos e erros de concorrência.
2. **Nmap (`-oN`):** extrai hosts, portas abertas, serviços e versões.
3. **Enum4linux:** extrai alvo, grupo de trabalho, detecção de sessão nula, lista de usuários, compartilhamentos e notas de política de senha.
4. **Genérico:** fallback seguro que sanitiza e contabiliza linhas de erro/alerta.

---

## Como Utilizar

```bash
# Gerar relatório consolidado em Markdown a partir dos exemplos sanitizados
python3 scripts/log_analyzer.py --input logs/examples --output reports/sample_summary.md --format markdown

# Gerar saída estruturada em JSON
python3 scripts/log_analyzer.py --input logs/examples --output reports/sample_summary.json --format json

# Gerar tabela CSV de achados e erros sanitizados
python3 scripts/log_analyzer.py --input logs/examples --output reports/sample_summary.csv --format csv

# Analisar logs locais privados salvos em logs/raw/ (ignorados no Git)
python3 scripts/log_analyzer.py --input logs/raw --output reports/minha_sessao.md --format markdown
```

---

## Execução dos Testes Unitários

```bash
python3 -m unittest discover -s tests -v
```
