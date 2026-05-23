<!--
  MONITO — README
  ============================================================================
  MIT License — Copyright (c) 2026 Otavio Tomaseli (otaviotomaseli)
  https://github.com/otaviotomaseli
-->

<p align="center">
  <img src="https://img.shields.io/badge/Monito-v1.0-5b7cfa?style=flat-square" alt="Version">
  <img src="https://img.shields.io/badge/Python-3.8%2B-3dd68c?style=flat-square&logo=python" alt="Python">
  <img src="https://img.shields.io/badge/Flask-3.0%2B-000000?style=flat-square&logo=flask" alt="Flask">
  <img src="https://img.shields.io/badge/license-MIT-5b7cfa?style=flat-square" alt="License">
</p>

<h1 align="center">Monito</h1>
<p align="center">
  <strong>Sistema de Monitoramento de Infraestrutura</strong><br>
  Enterprise-ready • Dashboard em tempo real • 4 tipos de verificação
</p>

---

## Visão Geral

**Monito** é um sistema de monitoramento de infraestrutura desenvolvido em Python/Flask, projetado para ambientes corporativos que precisam acompanhar a disponibilidade de servidores, sites, portas e resolução DNS em tempo real.

Com uma interface escura profissional (estilo GitHub Dark), o Monito oferece:

- **Dashboard interativo** com métricas, sparklines e contagem regressiva
- **Worker em background** que executa verificações periódicas sem travar o servidor
- **4 tipos de verificação**: ICMP Ping, HTTP/HTTPS, TCP Port e DNS
- **Proteções de rede** para não sobrecarregar a infraestrutura da empresa
- **Monitoramento de hardware** da máquina host (CPU, RAM, Disco, Rede)
- **Autenticação por sessão** com senha hasheada (SHA-256)
- **API REST** para integração com outros sistemas

---

## Índice

- [Arquitetura](#arquitetura)
- [Tipos de Verificação](#tipos-de-verificação)
- [Proteções de Rede](#proteções-de-rede)
- [Instalação](#instalação)
- [Configuração](#configuração)
- [Uso](#uso)
- [API REST](#api-rest)
- [Estrutura do Projeto](#estrutura-do-projeto)
- [Tecnologias](#tecnologias)
- [Licença](#licença)

---

## Arquitetura

```
                     ┌─────────────────────────────────────────┐
                     │            Flask (HTTP Server)          │
                     │                                         │
                     │  ┌───────────┐  ┌────────────────────┐  │
                     │  │  Login /  │  │   Dashboard HTML   │  │
                     │  │  Logout   │  │   (Jinja2 + JS)    │  │
                     │  └───────────┘  └────────────────────┘  │
                     │                                         │
                     │  ┌────────────────────────────────────┐  │
                     │  │         API REST (/api/*)          │  │
                     │  │  /monitors • /checks • /summary    │  │
                     │  │  /dashboard • /hardware • /test    │  │
                     │  └────────────────────────────────────┘  │
                     └──────────┬──────────────────────────────┘
                                │
          ┌─────────────────────┼─────────────────────┐
          ▼                     ▼                     ▼
  ┌───────────────┐   ┌───────────────┐   ┌───────────────────┐
  │  SQLite (DB)   │   │ Background   │   │   psutil (HW)     │
  │  monitors      │   │   Worker     │   │   CPU • RAM       │
  │  check_results │   │  (Thread)    │   │   Disco • Rede    │
  └───────────────┘   └───────────────┘   └───────────────────┘
```

### Componentes Principais

| Componente | Descrição |
|------------|-----------|
| **Flask** | Framework web que serve o dashboard, processa login e expõe a API REST |
| **Background Worker** | Thread `daemon` que executa verificações periódicas em loop (a cada 2s) |
| **SQLite** | Banco local com duas tabelas: `monitors` (alvos) e `check_results` (resultados) |
| **psutil** | Biblioteca de leitura de hardware para o footer do dashboard |
| **Jinja2** | Template engine para renderizar as páginas HTML com dados dinâmicos |

---

## Tipos de Verificação

### ICMP Ping (`ping`)
Verifica se um host responde a pacotes ICMP. Utiliza o comando `ping` do sistema operacional com timeout de 10s. Extrai a latência do output usando regex (compatível com português e inglês).

**Uso típico:** Servidores, roteadores, switches

### HTTP/HTTPS (`http`)
Faz uma requisição HTTP `HEAD` (apenas cabeçalhos, sem corpo) para verificar se um site está respondendo. Mede o TTFB (Time To First Byte) e classifica:
- `200` → Online
- `3xx` → Degradado
- `4xx/5xx` → Offline

**Uso típico:** Sites, APIs, balanceadores

### TCP Port (`port`)
Tenta estabelecer uma conexão TCP com `host:porta` (timeout 5s). Se a conexão for aceita, a porta está aberta.

**Uso típico:** Serviços específicos (SSH :22, HTTPS :443, banco de dados :3306)

### DNS (`dns`)
Usa `socket.getaddrinfo()` para verificar se um domínio resolve para um endereço IP.

**Uso típico:** Domínios, servidores DNS, CDNs

---

## Proteções de Rede

Projetado para ambientes corporativos onde múltiplos monitores podem impactar a rede:

| Proteção | Descrição |
|----------|-----------|
| **Semáforo** | Limite de verificações simultâneas (`MAX_CONCURRENT`, padrão 3) |
| **Jitter aleatório** | Atraso inicial randômico (0–30% do intervalo) para evitar rajada |
| **Gap entre checagens** | 1.5s de intervalo mínimo entre o início de cada verificação |
| **Intervalo configurável** | Padrão 60s por monitor, ajustável via `.env` |
| **Cleanup automático** | Limpeza de registros antigos (>30 dias) e limite de 20.000 por monitor |

---

## Instalação

### Pré-requisitos

- Python 3.8 ou superior
- pip (gerenciador de pacotes Python)
- Acesso ao terminal para executar o servidor

### Passos

```bash
# 1. Clone o repositório
git clone https://github.com/otaviotomaseli/Monito.git
cd Monito

# 2. Crie um ambiente virtual (recomendado)
python -m venv venv

# 3. Ative o ambiente virtual
# Windows:
venv\Scripts\activate
# Linux/Mac:
source venv/bin/activate

# 4. Instale as dependências
pip install -r requirements.txt

# 5. Configure as variáveis de ambiente (opcional)
cp .env.example .env
# Edite o .env com suas configurações

# 6. Inicie o servidor
python app.py
```

O servidor estará disponível em `http://127.0.0.1:5000`.

### Credenciais Padrão

- **Usuário:** `admin`
- **Senha:** `admin`

> ⚠️ **Altere a senha em produção** configurando `ADMIN_USER` e `ADMIN_PASS` no arquivo `.env`.

---

## Configuração

Todas as configurações são feitas via variáveis de ambiente (arquivo `.env`):

| Variável | Padrão | Descrição |
|----------|--------|-----------|
| `SECRET_KEY` | auto-gerada | Chave para assinar cookies de sessão |
| `ADMIN_USER` | `admin` | Nome de usuário do administrador |
| `ADMIN_PASS` | `admin` | Senha do administrador (armazenada como hash SHA-256) |
| `HOST` | `127.0.0.1` | IP onde o servidor escuta (`0.0.0.0` para disponível na rede) |
| `PORT` | `5000` | Porta do servidor |
| `DEBUG` | `false` | Modo debug do Flask (mantenha `false` em produção) |
| `CHECK_INTERVAL` | `60` | Segundos entre verificações de cada monitor |
| `MAX_CONCURRENT` | `3` | Máximo de verificações simultâneas |
| `CLEANUP_DAYS` | `30` | Dias para manter histórico de resultados |
| `MAX_RESULTS_PER_MONITOR` | `20000` | Limite máximo de registros por monitor |

---

## Uso

### Dashboard

Acesse `http://127.0.0.1:5000` e faça login. O dashboard exibe:

1. **Métricas no topo**: total de monitores, online, problemas e uptime médio
2. **Grid de monitores**: cards com status, latência, sparkline, uptime 24h e contagem regressiva
3. **Filtros**: Todos / Online / Degradados / Offline
4. **Footer com hardware**: CPU, RAM, Disco e tráfego de rede

### Gerenciar Monitores

- **Adicionar**: clique em "+ Novo" no canto superior direito
- **Editar**: clique no ícone ✏ no card do monitor
- **Testar**: clique no ícone ▶ para verificação imediata
- **Remover**: clique no ícone ✕ no card (com confirmação)

---

## API REST

Endpoints disponíveis (todos requerem autenticação via sessão):

### Monitores

| Método | Rota | Descrição |
|--------|------|-----------|
| `GET` | `/api/monitors` | Lista todos os monitores |
| `POST` | `/api/monitors` | Cria um novo monitor |
| `PUT` | `/api/monitors/:id` | Atualiza um monitor existente |
| `DELETE` | `/api/monitors/:id` | Remove um monitor e seus resultados |

### Verificações

| Método | Rota | Descrição |
|--------|------|-----------|
| `GET` | `/api/monitors/:id/checks` | Últimos N resultados de um monitor |
| `POST` | `/api/monitors/:id/test` | Executa verificação imediata (não salva) |
| `GET` | `/api/monitors/:id/uptime` | Percentual de uptime nas últimas N horas |

### Dashboard

| Método | Rota | Descrição |
|--------|------|-----------|
| `GET` | `/api/dashboard` | Dados completos de todos os monitores |
| `GET` | `/api/summary` | Resumo (total, online, offline, degradados) |
| `GET` | `/api/hardware` | Status do hardware (CPU, RAM, Disco, Rede) |

---

## Estrutura do Projeto

```
Monito/
├── app.py                 # Servidor Flask + Worker + API REST
├── requirements.txt       # Dependências do projeto
├── .env.example           # Exemplo de configuração
├── .gitignore             # Arquivos ignorados pelo Git
├── LICENSE                # MIT License
├── templates/
│   ├── login.html         # Página de login
│   └── dashboard.html     # Dashboard (CSS + HTML + JS)
└── monitor.db             # Banco SQLite (não versionado)
```

---

## Tecnologias

| Tecnologia | Versão | Finalidade |
|------------|--------|------------|
| [Python](https://www.python.org/) | 3.8+ | Linguagem principal |
| [Flask](https://flask.palletsprojects.com/) | 3.0+ | Servidor web e API |
| [Jinja2](https://jinja.palletsprojects.com/) | 3.x | Template engine |
| [SQLite](https://www.sqlite.org/) | 3.x | Banco de dados embarcado |
| [psutil](https://github.com/giampaolo/psutil) | 5.9+ | Monitoramento de hardware |

---

## Licença

Este projeto está licenciado sob a **MIT License** — veja o arquivo [LICENSE](LICENSE) para detalhes.

Copyright © 2026 **Otavio Tomaseli** ([otaviotomaseli](https://github.com/otaviotomaseli))

---

<p align="center">
  <sub>Desenvolvido com ❤️ para ambientes corporativos que exigem simplicidade e confiabilidade.</sub>
</p>
