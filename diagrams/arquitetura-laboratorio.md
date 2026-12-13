# Diagramas da Arquitetura do Laboratório

Este documento reúne os diagramas em formato **Mermaid** (renderizados nativamente no GitHub) que ilustram a topologia de rede do laboratório no Oracle VirtualBox, o fluxo metodológico da auditoria de autenticação, o processo de validação independente de achados, o pipeline offline do analisador de logs em Python e a arquitetura de defesa em profundidade.

---

## 1. Topologia de Rede Virtual (Oracle VirtualBox — Host-Only)

> Os IPs exibidos são **registros históricos do laboratório** e devem ser confirmados antes de novos testes. Nenhuma VM vulnerável possui acesso direto à internet ou à rede física (*Bridged*).

```mermaid
flowchart TB
    subgraph HOST["Host Físico (Workstation com Oracle VirtualBox)"]
        direction TB
        VBOXNET["Switch Virtual Host-Only (vboxnet0 / 192.168.56.0/24)"]

        subgraph KALI["VM 1: Kali Linux (Estação de Auditoria)"]
            K_IP["IP Histórico: 192.168.56.105"]
            K_TOOLS["Medusa 2.3 | Nmap | Enum4linux | smbclient | Python 3"]
        end

        subgraph META["VM 2: Metasploitable 2 (Alvo Isolado)"]
            M_IP["IP Histórico: 192.168.56.101"]
            M_SVC["FTP (TCP 21 - vsftpd) | SMB/NetBIOS (TCP 139/445 - Samba)"]
        end

        subgraph DVWA["VM 3: Ubuntu com DVWA (Alvo Web Isolado)"]
            D_IP["IP Histórico: 192.168.56.104"]
            D_SVC["Apache HTTP (TCP 80) | DVWA Login / Sessões PHP"]
        end

        KALI <-->|"Tráfego autorizado e controlado"| VBOXNET
        VBOXNET <-->|"Somente Host-Only (Sem Bridged)"| META
        VBOXNET <-->|"Somente Host-Only (Sem Internet)"| DVWA
    end

    EXT["Rede Externa / Internet"]
    EXT -.-x|"Bloqueado por isolamento Host-Only"| VBOXNET
```

---

## 2. Fluxo Metodológico da Auditoria de Autenticação

O fluxo abaixo reforça os controles éticos e técnicos do projeto: validação prévia de escopo, separação entre reconhecimento e testes controlados, verificação independente obrigatória e foco em recomendações defensivas.

```mermaid
flowchart LR
    A["1. Confirmação de Escopo e IPs"] --> B["2. Reconhecimento Passivo/Ativo (Nmap e Enum4linux)"]
    B --> C{"Serviços e Versões Mapeados?"}
    C -- "Não" --> A
    C -- "Sim" --> D["3. Testes Controlados por Protocolo (FTP, Web DVWA, SMB)"]
    D --> E["4. Validação Independente (ftp / smbclient / HTTP)"]
    E --> F{"Confirmado de Forma Independente?"}
    F -- "Não" --> G["Classificar como Falso Positivo ou Pendente"]
    F -- "Sim" --> H["Registrar Evidência Sanitizada (Sem Senhas/Cookies)"]
    G --> I["5. Análise Offline de Logs (log_analyzer.py)"]
    H --> I
    I --> J["6. Relatório Técnico e Recomendações Defensivas"]
```

---

## 3. Fluxo de Validação Independente vs. Falso Positivo

Muitas ferramentas de auditoria automatizada interpretam banners ou códigos HTTP de forma heurística. O diagrama de sequência demonstra por que um retorno `[SUCCESS]` do Medusa **nunca** deve ser declarado válido sem verificação independente.

```mermaid
sequenceDiagram
    participant Op as Operador (Kali)
    participant Med as Medusa 2.3
    participant Alvo as Serviço Alvo (FTP / HTTP / SMB)
    participant Cli as Cliente Nativo (ftp / smbclient)

    Op->>Med: Execução controlada em laboratório (escopo confirmado)
    Med->>Alvo: Tentativas de autenticação conforme parâmetros
    Alvo-->>Med: Resposta do protocolo (ex.: HTTP 200 ou sessão guest SMB)
    Med-->>Op: Registro em log ([SUCCESS] potencial)
    Note over Op: Regra de Segurança: NÃO declarar válido ainda
    Op->>Cli: Verificação independente manual (conta/sessão real)
    Cli->>Alvo: Autenticação direta e validação de contexto
    alt Autenticação real confirmada
        Alvo-->>Cli: Sessão autenticada confirmada
        Note over Op: Registrar evidência sanitizada (credenciais mascaradas)
    else Sessão guest / redirecionamento / resposta ambígua
        Alvo-->>Cli: Acesso negado ou sessão anônima/guest
        Note over Op: Classificar como Falso Positivo e documentar causa raiz
    end
```

---

## 4. Pipeline Offline do Analisador de Logs (`scripts/log_analyzer.py`)

O utilitário Python desenvolvido neste projeto opera exclusivamente sobre arquivos locais já existentes, sem executar ataques nem realizar chamadas de rede.

```mermaid
flowchart LR
    subgraph INPUT["Entrada Local (Somente Leitura)"]
        L1["Logs Medusa (.log / .txt)"]
        L2["Saídas Nmap (.txt / .nmap)"]
        L3["Saídas Enum4linux (.txt)"]
    end

    subgraph ENGINE["scripts/log_analyzer.py (100% Offline)"]
        P1["Detecção Automática de Formato"]
        P2["Parsers Estruturados (Regex)"]
        P3["Sanitizador de Segredos (Senhas, Cookies, Tokens)"]
        P4["Detector de Falsos Positivos e Status Pendente"]
        P1 --> P2 --> P3 --> P4
    end

    subgraph OUTPUT["Relatórios Sanitizados"]
        O1["Resumo Markdown (.md)"]
        O2["Dados Estruturados (.json)"]
        O3["Tabela de Eventos (.csv)"]
    end

    L1 --> P1
    L2 --> P1
    L3 --> P1
    P4 --> O1
    P4 --> O2
    P4 --> O3
```

---

## 5. Arquitetura de Defesa em Profundidade contra Força Bruta e Password Spraying

```mermaid
flowchart TB
    ATK["Tentativa de Força Bruta / Password Spraying"] --> C1

    subgraph C1["Camada 1 — Rede e Perímetro"]
        N1["Segmentação de Rede / Firewall (Bloquear FTP e SMB expostos)"]
        N2["Rate Limiting / WAF / Fail2ban"]
    end

    subgraph C2["Camada 2 — Protocolo e Aplicação"]
        A1["Substituir FTP por SFTP (SSH com chaves)"]
        A2["Desabilitar SMBv1, Null Sessions e Guest Fallback"]
        A3["Tokens Anti-CSRF, CAPTCHA progressivo e TLS (HTTPS)"]
    end

    subgraph C3["Camada 3 — Identidade e Autenticação"]
        I1["MFA (Autenticação Multifator)"]
        I2["Senhas longas / bloqueio de senhas comuns (NIST SP 800-63B)"]
        I3["Lockout progressivo e atraso exponencial (backoff)"]
    end

    subgraph C4["Camada 4 — Monitoramento e Resposta"]
        M1["Centralização de Logs (auth.log, vsftpd.log, log.smbd, Apache)"]
        M2["Correlação SIEM (detecção de múltiplos usuários por IP)"]
        M3["Alertas e resposta automatizada / bloqueio de origem"]
    end

    C1 --> C2 --> C3 --> C4
```
