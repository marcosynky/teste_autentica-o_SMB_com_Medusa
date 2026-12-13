# DIO — Auditoria de Autenticação e Simulação de Força Bruta com Medusa e Kali Linux

![Finalidade](https://img.shields.io/badge/Finalidade-Educacional%20%26%20Defensiva-2ea44f)
![Ambiente](https://img.shields.io/badge/Laborat%C3%B3rio-Oracle%20VirtualBox%20Host--Only-0969da)
![Ferramenta](https://img.shields.io/badge/Medusa-2.3-informational)
![Python](https://img.shields.io/badge/Python-3.8%2B%20(Stdlib)-3776ab)
![Licença](https://img.shields.io/badge/Licen%C3%A7a-MIT-lightgrey)

Repositório técnico e educacional desenvolvido para o desafio da **DIO (Digital Innovation One)**: **"Simulando um Ataque de Brute Force de Senhas com Medusa e Kali Linux"**.

O projeto documenta, sob a perspectiva de engenharia de cibersegurança (auditoria de autenticação e defesa), o funcionamento de protocolos legados e web (**FTP**, **HTTP/DVWA** e **SMB**), o uso analítico dos parâmetros do **Medusa 2.3**, a identificação de falsos positivos, recomendações de *hardening* e um **analisador/sanitizador offline de logs em Python**.

> [!IMPORTANT]
> **Aviso Ético e de Escopo:** Todo este material foi elaborado exclusivamente para estudo em **laboratório virtual isolado e autorizado** (Oracle VirtualBox em rede *Host-Only*). **Não** execute testes contra endereços externos, **não** publique senhas reais, cookies ou tokens, e **nunca** exponha o DVWA ou o Metasploitable 2 fora da rede virtual isolada. Consulte [SECURITY.md](./SECURITY.md) antes de iniciar.

---

## 1. Visão Geral do Laboratório

> [!NOTE]
> Os endereços IP abaixo são **registros históricos do laboratório** e devem ser confirmados localmente (`ip -br addr show`) antes de qualquer nova atividade prática.

| Máquina Virtual | Papel | IP Histórico (Confirmar) | Serviços / Ferramentas | Rede VirtualBox |
| :--- | :--- | :--- | :--- | :--- |
| **Kali Linux** | Estação de auditoria e análise | `192.168.56.105` | Medusa 2.3, Nmap, Enum4linux, `smbclient`, `ftp`, Python 3 | *Host-Only* (`vboxnet0`) |
| **Metasploitable 2** | Alvo isolado (FTP e SMB) | `192.168.56.101` | `vsftpd` (`21/tcp`), Samba/NetBIOS (`139/tcp`, `445/tcp`) | **Somente** *Host-Only* |
| **Ubuntu + DVWA** | Alvo isolado (Web / HTTP) | `192.168.56.104` | Apache/PHP/MySQL (`80/tcp`), DVWA | **Somente** *Host-Only* |

```mermaid
flowchart LR
    KALI["Kali Linux (192.168.56.105 histórico)"] <--> SW["VirtualBox Host-Only (192.168.56.0/24)"]
    SW <--> META["Metasploitable 2 (192.168.56.101 histórico) — FTP / SMB"]
    SW <--> DVWA["Ubuntu + DVWA (192.168.56.104 histórico) — HTTP"]
    EXT["Internet / Rede Externa"] -.-x|"Isolado"| SW
```

Veja todos os diagramas detalhados (topologia, metodologia, validação independente, pipeline de logs e defesa em profundidade) em [diagrams/arquitetura-laboratorio.md](./diagrams/arquitetura-laboratorio.md).

---

## 2. Índice da Documentação Técnica

Todos os guias práticos seguem um padrão rigoroso em português brasileiro contendo: *Objetivo, Ferramentas, Pré-requisitos, Procedimento, Comandos documentados, Explicação dos parâmetros, Resultado observado, Evidências, Análise técnica, Limitações e Recomendações defensivas*.

| # | Documento | Tema / Atividade Coberta |
| :-: | :--- | :--- |
| 01 | [docs/01-arquitetura-laboratorio.md](./docs/01-arquitetura-laboratorio.md) | Topologia VirtualBox *Host-Only*, IPs históricos e checklist de isolamento |
| 02 | [docs/02-reconhecimento-servicos.md](./docs/02-reconhecimento-servicos.md) | Reconhecimento de serviços com Nmap e Enum4linux |
| 03 | [docs/03-auditoria-ftp.md](./docs/03-auditoria-ftp.md) | Auditoria de autenticação FTP (`vsftpd`) e validação independente via cliente `ftp` |
| 04 | [docs/04-cenario-web-dvwa.md](./docs/04-cenario-web-dvwa.md) | Cenário web isolado com DVWA, níveis de segurança, anti-CSRF e sanitização de cookies |
| 05 | [docs/05-password-spraying-smb.md](./docs/05-password-spraying-smb.md) | Teste controlado de autenticação SMB, classificação metodológica, falsos positivos *guest* e medidas defensivas |
| 06 | [docs/06-referencia-parametros-medusa.md](./docs/06-referencia-parametros-medusa.md) | Guia completo dos parâmetros e módulos do Medusa 2.3 |
| 07 | [docs/07-resultados-e-evidencias.md](./docs/07-resultados-e-evidencias.md) | Matriz consolidada de resultados e critérios de evidência independente |
| 08 | [docs/08-falsos-positivos-e-erros.md](./docs/08-falsos-positivos-e-erros.md) | Diagnóstico de falsos positivos (HTTP 200, *guest* SMB) e erros de configuração |
| 09 | [docs/09-recomendacoes-defensivas.md](./docs/09-recomendacoes-defensivas.md) | Hardening (SFTP, SMBv2/v3, Web/MFA), Fail2ban, *rate limiting* e detecção SIEM |
| — | [diagrams/arquitetura-laboratorio.md](./diagrams/arquitetura-laboratorio.md) | Diagramas Mermaid da arquitetura, metodologia e defesa em profundidade |

---

## 3. Analisador e Sanitizador Offline de Logs (`scripts/log_analyzer.py`)

O repositório inclui um utilitário em **Python 3 (apenas biblioteca padrão)** que organiza e resume logs locais do Medusa, Nmap e Enum4linux **sem executar ataques nem abrir conexões de rede**:

- **Sanitização automática:** mascara senhas (`Password: [REDACTED]`), cookies (`PHPSESSID`, `Cookie`, `Set-Cookie`), tokens anti-CSRF (`user_token`) e cabeçalhos `Authorization`/`Bearer`;
- **Validação independente obrigatória:** nunca declara uma credencial como válida — todo evento `[SUCCESS]` é marcado como `PENDENTE_VALIDACAO_INDEPENDENTE` ou `SUSPEITA_FALSO_POSITIVO`;
- **Heurísticas de falso positivo:** detecta automaticamente múltiplos retornos positivos para o mesmo usuário, indicadores de sessão *guest*/*anonymous* e erros de conexão/limite de taxa;
- **Exportação flexível:** gera relatórios prontos em **Markdown**, **JSON** ou **CSV**.

### Uso Rápido

```bash
# Gerar resumo sanitizado em Markdown a partir dos logs sintéticos de exemplo
python3 scripts/log_analyzer.py \
  --input logs/examples \
  --output reports/sample_summary.md \
  --format markdown

# Executar a suíte de testes unitários (inclui verificação estática de isolamento offline)
python3 -m unittest discover -s tests -v
```

Consulte a documentação completa em [scripts/README.md](./scripts/README.md) e um exemplo de saída em [reports/sample_summary.md](./reports/sample_summary.md).

---

## 4. Estrutura do Repositório

```text
dio-medusa-brute-force-lab/
├── README.md                                  # Visão geral e navegação principal
├── SECURITY.md                                # Política de uso ético, escopo e sanitização
├── LICENSE                                    # Licença MIT
├── .gitignore                                 # Proteção contra versionamento de logs reais e credenciais
├── docs/                                      # Documentação técnica detalhada (01 a 09)
├── diagrams/                                  # Diagramas Mermaid da arquitetura e defesa
├── images/                                    # Capturas de tela sanitizadas da execução do laboratório
│   └── evidence/
│       ├── kali/                              # Evidências visuais capturadas na VM Kali Linux
│       └── metasploitable/                    # Evidências visuais capturadas na VM Metasploitable 2
├── scripts/                                   # Analisador/sanitizador offline de logs em Python
├── tests/                                     # Testes unitários do analisador (unittest)
├── logs/
│   ├── raw/                                   # Logs brutos locais (ignorados pelo Git)
│   └── examples/                              # Logs sintéticos sanitizados para estudo e testes
├── reports/                                   # Relatórios gerados (inclui sample_summary.md)
└── wordlists/                                 # Diretrizes de listas sintéticas (sem senhas reais)
```

### Evidências Visuais do Laboratório

As capturas de tela do ambiente isolado estão organizadas em `images/evidence/`:

| VM | Arquivo | Etapa Documentada | Observação |
| :--- | :--- | :--- | :--- |
| **Metasploitable 2** | [01-ip-metasploitable.png](./images/evidence/metasploitable/01-ip-metasploitable.png) | Confirmação da interface `eth0` (`192.168.56.101/24`) | Verificação local na VM alvo |
| **Kali Linux** | [01-ip-kali-e-ping-metasploitable.png](./images/evidence/kali/01-ip-kali-e-ping-metasploitable.png) | Confirmação do IP (`192.168.56.105/24`) e conectividade `ping` | 4 pacotes transmitidos, 0% de perda |
| **Kali Linux** | [03-verificacao-portas-smb.png](./images/evidence/kali/03-verificacao-portas-smb.png) | Verificação de disponibilidade das portas SMB (`139/tcp`, `445/tcp`) | Samba `3.X - 4.X` identificado |
| **Kali Linux** | [06-execucao-medusa.png](./images/evidence/kali/06-execucao-medusa.png) | Registro da execução do experimento SMB no laboratório | Revisar sanitização de credenciais antes de publicar |

<details>
<summary>Pré-visualização das evidências de ambiente e conectividade</summary>

#### Confirmação de IP — Metasploitable 2
![Confirmação de IP no Metasploitable 2](./images/evidence/metasploitable/01-ip-metasploitable.png)

#### Confirmação de IP e conectividade (`ping`) — Kali Linux
![IP e ping no Kali Linux](./images/evidence/kali/01-ip-kali-e-ping-metasploitable.png)

#### Verificação de portas SMB — Kali Linux
![Verificação de portas SMB](./images/evidence/kali/03-verificacao-portas-smb.png)

</details>

> [!CAUTION]
> Antes de publicar imagens no GitHub, oculte quaisquer credenciais visíveis, cookies (`PHPSESSID`), tokens (`user_token`) e informações sensíveis, conforme [SECURITY.md](./SECURITY.md).

---

## 5. Controles de Segurança e Conformidade Aplicados

- [x] Escopo estritamente restrito ao laboratório virtual isolado (*Host-Only*).
- [x] IPs documentados explicitamente como registros históricos sujeitos à confirmação prévia.
- [x] Ausência total de senhas reais, wordlists vazadas, cookies ou tokens nos arquivos versionados.
- [x] Regra de **evidência independente** antes de classificar qualquer credencial como válida.
- [x] Nenhum comando ofensivo executado automaticamente; script Python 100% offline e auditável por teste estático de imports.
- [x] Foco equilibrado em diagnóstico de falsos positivos e controles defensivos reais.

---

## 6. Referências Técnicas

- **NIST SP 800-63B** — *Digital Identity Guidelines: Authentication and Lifecycle Management*
- **OWASP Cheat Sheet Series** — *Authentication Cheat Sheet* & *Blocking Brute Force Attacks*
- **Medusa Project (Foofus Networks)** — Documentação de módulos e parâmetros (`medusa -d`, `medusa -M <mod> -q`)
- **Samba Documentation** — Parâmetros `server min protocol`, `server signing`, `restrict anonymous` e `map to guest`
- **OpenSSH & vsftpd Manuals** — Migração para SFTP com autenticação por chaves e controle de taxa
