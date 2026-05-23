"""
MONITO — Sistema de Monitoramento de Infraestrutura
====================================================
Framework: Flask (Python 3.8+)
Descricao:  Monitora servidores via ICMP Ping, HTTP, TCP Port e DNS.
            Possui worker em background para verificacoes periodicas,
            autenticacao por sessao, dashboard em tempo real e APIs REST.

Arquitetura:
  Flask (HTTP) ──┬── Background Worker (thread, verificacoes a cada 60s)
                 ├── SQLite (persistencia: monitores + resultados)
                 ├── API REST (/api/*) para o frontend
                 └── Templates Jinja2 (login + dashboard)

MIT License — Copyright (c) 2026 Otavio Tomaseli (otaviotomaseli)
https://github.com/otaviotomaseli
"""

# =============================================================================
# IMPORTS — Cada biblioteca tem uma funcao especifica no projeto
# =============================================================================

import subprocess   # Executa comandos no sistema (usado pelo ping via shell)
import platform     # Identifica o SO (Windows/Linux) para ajustar parametros do ping
import re           # Expressoes regulares para extrair latencia do output do ping
import sqlite3      # Banco de dados SQLite local (monitor.db)
import os           # Acesso a variaveis de ambiente (.env) e caminhos de arquivo
import hashlib      # SHA-256 para hash da senha do admin (NUNCA guardamos senha pura)
import secrets      # Gera chave secreta aleatoria para a sessao Flask se nao configurada
import time         # Medicao de tempo (latencia, intervalos, timestamps)
import random       # Jitter aleatorio para espalhar as verificacoes na rede
import urllib.request  # Faz requisicoes HTTP (usado pelo check do tipo 'http')
import socket       # Conexoes TCP (usado pelo check do tipo 'port' e DNS)
import threading    # Thread em background para o worker de monitoramento
from contextlib import contextmanager  # Decorador para criar gerenciador de contexto SQLite
from functools import wraps            # Decorador para manter metadados da funcao original
from datetime import datetime, timedelta, timezone  # Manipulacao de datas e fusos
from flask import (Flask, render_template, request, jsonify,
                   session, redirect, url_for, abort)       # Framework web
import psutil       # Leitura de hardware: CPU, RAM, Disco, Rede
import ipaddress   # Validacao de IPs (seguranca: evita injecao de comando)

# =============================================================================
# CONFIGURACAO — Tudo via ambiente (.env) com fallback seguro
# =============================================================================

app = Flask(__name__)

# SECRET_KEY: usada pelo Flask para assinar os cookies de sessao.
# Se nao definir no .env, gera uma aleatoria a cada restart (invalida sessoes antigas).
app.secret_key = os.environ.get('SECRET_KEY', secrets.token_hex(32))

# Configuracoes de seguranca da sessao:
# - HTTPOnly: impede acesso ao cookie via JavaScript (mitiga XSS)
# - SameSite=Lax: evita CSRF em requisicoes cross-site
# - Secure: so envia o cookie por HTTPS (desabilitado para dev local)
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE='Lax',
    SESSION_COOKIE_SECURE=False,  # True em producao com HTTPS
    PERMANENT_SESSION_LIFETIME=timedelta(hours=8),  # Sessao expira apos 8h
)

# Controle de rate limiting para login (prevencao de brute-force).
# Dicionario { IP: [timestamp1, timestamp2, ...] }
_login_attempts = {}
LOGIN_RATE_LIMIT = 5       # Maximo de tentativas
LOGIN_RATE_WINDOW = 300    # Janela de 5 minutos (segundos)

# Credenciais do admin. A senha NUNCA e armazenada em texto puro — apenas o hash SHA-256.
# Padrao: usuario=admin, senha=admin (MUDE em producao via .env)
ADMIN_USER = os.environ.get('ADMIN_USER', 'admin')
ADMIN_PASS_HASH = hashlib.sha256(
    os.environ.get('ADMIN_PASS', 'admin').encode()
).hexdigest()

# Caminho absoluto para o banco SQLite (sempre na pasta do projeto)
DB_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'monitor.db')

# Intervalo padrao entre verificacoes (em segundos).
# Cada monitor espera esse tempo entre uma checagem e outra.
CHECK_INTERVAL = int(os.environ.get('CHECK_INTERVAL', 60))

# Numero maximo de verificacoes que podem rodar AO MESMO TEMPO.
# Evita sobrecarregar a rede da empresa com muitos pings simultaneos.
MAX_CONCURRENT_CHECKS = int(os.environ.get('MAX_CONCURRENT', 3))

# Gap minimo (em segundos) entre o inicio de uma checagem e a proxima.
CHECK_GAP = 1.5

# CLEANUP_DAYS: quantidade de dias para manter o historico de verificacoes.
# Registros mais antigos que isso sao apagados automaticamente pelo worker.
# Configuravel via .env para adequar a politica de retencao da empresa.
# Padrao: 30 dias (valor razoavel para a maioria dos casos).
CLEANUP_DAYS = int(os.environ.get('CLEANUP_DAYS', 30))

# MAX_RESULTS_PER_MONITOR: limite maximo de linhas na tabela check_results
# por monitor. Evita que o banco cresca indefinidamente (problema de disco).
# Quando o limite e atingido, os registros mais antigos sao deletados.
# Padrao: 20.000 registros por monitor (~20KB com dados tipicos).
MAX_RESULTS_PER_MONITOR = int(os.environ.get('MAX_RESULTS_PER_MONITOR', 20000))

# =============================================================================
# DATABASE — Gerenciamento de conexao SQLite
# =============================================================================

@contextmanager
def get_db():
    """
    Gerenciador de contexto para conexoes SQLite.
    Uso: with get_db() as conn: conn.execute(...)
    Vantagens:
      - Garante que a conexao SEMPRE sera fechada (mesmo em erros)
      - Faz commit automatico no final
      - Usa row_factory para retornar dicionarios (acesso por nome)
      - WAL mode permite leitura durante escrita
      - busy_timeout evita 'database is locked' em acesso concorrente
    """
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row          # Retorna linhas como dicionarios
    conn.execute("PRAGMA journal_mode=WAL") # Write-Ahead Log: melhor performance concorrente
    conn.execute("PRAGMA busy_timeout=5000") # Se travar, espera 5s antes de dar erro
    try:
        yield conn
        conn.commit()  # Salva todas as alteracoes no final
    finally:
        conn.close()   # Fecha a conexao (essencial para nao vazar conexoes)


def init_db():
    """
    Inicializa o banco de dados.
    Cria as tabelas se nao existirem (idempotente — pode chamar varias vezes).
    Remove tabelas legadas do projeto anterior (MarkWeb) que nao sao mais usadas.
    """
    with get_db() as conn:
        conn.executescript('''
            -- Remove tabelas legadas do projeto anterior (MarkWeb):
            --   servidores: antiga tabela de alvos (substituida por monitors)
            --   historico:  antiga tabela de quedas (substituida por check_results)
            --   atalhos:    atalhos de desktop (nao faz parte do monitoramento)
            -- Usamos DROP TABLE IF EXISTS para ignorar caso ja tenham sido removidas.
            DROP TABLE IF EXISTS servidores;
            DROP TABLE IF EXISTS historico;
            DROP TABLE IF EXISTS atalhos;

            -- Tabela de monitores: cada linha = um alvo que esta sendo monitorado
            CREATE TABLE IF NOT EXISTS monitors (
                id              INTEGER PRIMARY KEY AUTOINCREMENT,  -- ID unico
                name            TEXT NOT NULL,       -- Nome amigavel (ex: "Servidor Web")
                target          TEXT NOT NULL,       -- Alvo (IP, URL, dominio)
                check_type      TEXT NOT NULL DEFAULT 'ping',  -- Tipo: ping, http, port, dns
                port            INTEGER,             -- Porta (so para tipo 'port')
                interval_seconds INTEGER DEFAULT 30,  -- Intervalo个人izado (futuro)
                created_at      TEXT NOT NULL,       -- Data de criacao (ISO 8601)
                enabled         INTEGER DEFAULT 1    -- 1=ativo, 0=desativado
            );

            -- Tabela de resultados: cada linha = uma verificacao executada
            CREATE TABLE IF NOT EXISTS check_results (
                id              INTEGER PRIMARY KEY AUTOINCREMENT,
                monitor_id      INTEGER NOT NULL,            -- FK para monitors.id
                status          TEXT NOT NULL,               -- 'online','offline','degraded','error'
                response_time_ms REAL,                       -- Latencia em milissegundos (ou NULL)
                error           TEXT,                        -- Mensagem de erro (ou NULL)
                checked_at      TEXT NOT NULL,               -- Timestamp da verificacao (ISO 8601)
                FOREIGN KEY(monitor_id) REFERENCES monitors(id)
            );

            -- Indices para buscar resultados rapidamente por monitor + data
            CREATE INDEX IF NOT EXISTS idx_cr_monitor_time ON check_results(monitor_id, checked_at);
            CREATE INDEX IF NOT EXISTS idx_cr_time ON check_results(checked_at);
        ''')


# =============================================================================
# AUTENTICACAO — Decorator para proteger rotas
# =============================================================================

def login_required(f):
    """
    Decorator que exige autenticacao para acessar uma rota.
    - Se nao estiver logado e for requisicao JSON: retorna HTTP 401
    - Se nao estiver logado e for navegador: redireciona para /login
    """
    @wraps(f)
    def decorated(*args, **kwargs):
        if 'user' not in session:
            if request.is_json:
                return jsonify({"error": "Unauthorized"}), 401
            return redirect(url_for('login'))
        return f(*args, **kwargs)
    return decorated


# =============================================================================
# CHECK TYPES — Definicao dos tipos de verificacao disponiveis
# =============================================================================

CHECK_TYPES = {
    'ping': {
        'label': 'ICMP Ping',
        'icon': 'PING',
        'desc': 'Verifica disponibilidade via ICMP'
    },
    'http': {
        'label': 'HTTP/HTTPS',
        'icon': 'HTTP',
        'desc': 'Verifica resposta HTTP 200'
    },
    'port': {
        'label': 'TCP Port',
        'icon': 'PORT',
        'desc': 'Verifica se a porta TCP esta aberta'
    },
    'dns': {
        'label': 'DNS',
        'icon': 'DNS',
        'desc': 'Verifica resolucao de dominio'
    },
}


# =============================================================================
# FUNCOES DE VERIFICACAO — Cada tipo tem sua propria logica
# =============================================================================

def sanitize_target(target, check_type):
    """
    Valida e sanitiza o alvo conforme o tipo de verificacao.
    Previne injecao de comando e outros ataques.

    - ping: aceita IP ou hostname (apenas caracteres seguros)
    - http: aceita URL com http/https (valida formato)
    - port: aceita IP ou hostname
    - dns:  aceita dominio ou IP

    Retorna o target sanitizado ou lanca ValueError.
    """
    # Remove espacos extras e caracteres de controle
    target = target.strip()

    if not target:
        raise ValueError("Target vazio")

    if check_type == 'ping':
        # Tenta interpretar como IP primeiro
        try:
            ipaddress.ip_address(target)
            return target
        except ValueError:
            pass
        # Se nao for IP, valida como hostname (apenas letras, numeros, hifen, ponto)
        if re.match(r'^[a-zA-Z0-9.-]+$', target):
            return target
        raise ValueError("Target invalido para ping")

    # Para os demais tipos, o proprio protocolo ja valida (URL malformada falha,
    # DNS invalido falha, conexao TCP falha). Mas bloqueamos caracteres perigosos.
    if re.search(r'[;&|`$(){}<>]', target):
        raise ValueError("Caracteres proibidos no target")

    return target


def check_ping(target):
    """
    Verifica disponibilidade via ICMP Ping.
    Usa o comando 'ping' do sistema.
    NOTA: usa shell=False + lista de argumentos para PREVENIR injecao de comando.
    Retorna: (status, response_time_ms, error)
    """
    sistema = platform.system().lower()
    # Usando lista de argumentos (shell=False) — seguro contra injecao
    cmd = ['ping']
    if sistema == 'windows':
        cmd.extend(['-n', '1'])
    else:
        cmd.extend(['-c', '1'])
    cmd.append(target)

    start = time.time()
    try:
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
        elapsed = int((time.time() - start) * 1000)

        if result.returncode == 0:
            if sistema == 'windows':
                m = re.search(r'tempo[=<]\s*(\d+)\s*ms', result.stdout)
            else:
                m = re.search(r'time[=<]\s*(\d+)\s*ms', result.stdout)

            latencia = int(m.group(1)) if m else elapsed
            return 'online', latencia, None
        return 'offline', None, 'Host unreachable'

    except subprocess.TimeoutExpired:
        return 'offline', None, 'Timeout'
    except Exception as e:
        return 'error', None, 'Falha na verificacao'


def check_http(target):
    """
    Verifica site via requisicao HTTP HEAD.
    Usa method='HEAD' para NAO baixar o corpo da pagina (mais rapido e leve).
    Mede o tempo ate o servidor responder (TTFB — Time To First Byte).
    Retorna: (status, response_time_ms, error)
    """
    start = time.time()
    try:
        # Cria requisicao HEAD (so cabeçalhos, sem corpo)
        req = urllib.request.Request(
            target, method='HEAD',
            headers={'User-Agent': 'Monito/1.0'}  # Identifica como monitor, nao como browser
        )
        with urllib.request.urlopen(req, timeout=10) as resp:
            elapsed = int((time.time() - start) * 1000)
            code = resp.getcode()

            if code == 200:
                return 'online', elapsed, None
            if 200 <= code < 400:
                # Codigos 3xx (redirecionamento) sao considerados 'degraded'
                return 'degraded', elapsed, f'HTTP {code}'
            # 4xx ou 5xx = offline
            return 'offline', elapsed, f'HTTP {code}'

    except Exception as e:
        elapsed = int((time.time() - start) * 1000)
        # Retorna mensagem generica para nao vazar detalhes internos
        return 'offline', elapsed, 'Falha na requisicao HTTP'


def check_port(target, port):
    """
    Verifica se uma porta TCP esta aberta.
    Tenta estabelecer conexao TCP com o host:porta.
    Se conectar (connect_ex retorna 0), a porta esta aberta.
    Retorna: (status, response_time_ms, error)
    """
    start = time.time()
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(5)  # Timeout de 5s para nao travar
        result = sock.connect_ex((target, port))
        elapsed = int((time.time() - start) * 1000)
        sock.close()

        if result == 0:
            return 'online', elapsed, None
        return 'offline', elapsed, f'Port {port} closed/refused'

    except Exception as e:
        return 'offline', None, 'Falha na conexao TCP'


def check_dns(target):
    """
    Verifica resolucao DNS de um dominio.
    Usa getaddrinfo() que consulta o DNS configurado no sistema.
    Retorna: (status, response_time_ms, error)
    """
    start = time.time()
    try:
        # getaddrinfo resolve o dominio para IP
        socket.getaddrinfo(target, 80)
        elapsed = int((time.time() - start) * 1000)
        return 'online', elapsed, None
    except Exception as e:
        return 'offline', None, 'Falha na resolucao DNS'


# Dicionario que mapeia tipo de check -> funcao correspondente
CHECK_FUNCS = {
    'ping': check_ping,
    'http': check_http,
    'port': check_port,
    'dns': check_dns,
}


def run_check(monitor):
    """
    Executa a verificacao apropriada para o monitor.
    O 'monitor' e um dicionario (sqlite3.Row) com os campos da tabela 'monitors'.
    Retorna: (status, response_time_ms, error)
    """
    func = CHECK_FUNCS.get(monitor['check_type'])
    if not func:
        return 'error', None, 'Invalid check type'

    # O check 'port' precisa de um parametro extra (porta)
    if monitor['check_type'] == 'port':
        return func(monitor['target'], monitor['port'])
    return func(monitor['target'])


# =============================================================================
# BACKGROUND WORKER — Thread que monitora continuamente
# =============================================================================

# Dicionario compartilhado entre Worker e API REST.
# Contem: { monitor_id: timestamp_proxima_verificacao }
# Usado pelo frontend para mostrar contador regressivo.
schedule = {}
schedule_lock = threading.Lock()


class MonitorWorker(threading.Thread):
    """
    Thread em background que executa as verificacoes periodicamente.
    E uma daemon thread (morre quando o processo principal termina).

    Funcionamento:
      1. A cada 2s, verifica se algum monitor precisa ser checado
      2. Mantem um cronograma individual para cada monitor (next_check)
      3. Usa um semaforo para limitar verificacoes simultaneas
      4. Espalha as checagens com jitter (para nao sobrecarregar a rede)
    """

    def __init__(self):
        super().__init__(daemon=True)
        self.semaphore = threading.Semaphore(MAX_CONCURRENT_CHECKS)
        self.next_check = {}     # { monitor_id: timestamp_proxima_checagem }
        self.last_cleanup = 0    # Timestamp da ultima limpeza de dados antigos

    def schedule_all(self, monitors):
        """
        Agenda a primeira verificacao para monitores novos.
        Cada monitor novo recebe um jitter aleatorio (0 a 30% do intervalo)
        para evitar que todos comeccem ao mesmo tempo.
        """
        now = time.time()
        for m in monitors:
            mid = m['id']
            if mid not in self.next_check:
                # Jitter: atraso inicial aleatorio para espalhar na rede
                jitter = random.uniform(0, CHECK_INTERVAL * 0.3)
                self.next_check[mid] = now + jitter

        # Sincroniza o dicionario global (acessivel pela API)
        with schedule_lock:
            schedule.clear()
            schedule.update(self.next_check)

    def run(self):
        """
        Loop principal do worker.
        Executado em thread separada (nao bloqueia o Flask).
        """
        time.sleep(2)  # Pequeno atraso inicial para o servidor terminar de iniciar

        while True:
            try:
                # Busca todos os monitores ativos no banco
                with get_db() as conn:
                    monitors = conn.execute(
                        'SELECT * FROM monitors WHERE enabled = 1'
                    ).fetchall()

                # Agenda monitores novos (que ainda nao tem cronograma)
                self.schedule_all(monitors)

                now = time.time()
                now_dt = datetime.now(timezone.utc)
                now_iso = now_dt.isoformat()

                # Percorre cada monitor e ve se ja pode verificar
                for m in monitors:
                    mid = m['id']
                    interval = m['interval_seconds'] or CHECK_INTERVAL

                    # Se ainda nao chegou a hora, pula
                    if self.next_check.get(mid, 0) > now:
                        continue

                    # Atualiza o cronograma para a proxima verificacao
                    self.next_check[mid] = now + interval

                    # Tenta adquirir o semaforo (limite de concorrencia)
                    # Se nao conseguir (max simultaneos atingido), pula
                    if not self.semaphore.acquire(blocking=False):
                        continue

                    # Dispara a verificacao em uma sub-thread
                    t = threading.Thread(
                        target=self.execute_check,
                        args=(m, now_iso),
                        daemon=True
                    )
                    t.start()

                    # Aguarda o gap entre checagens (evita pico de rede)
                    time.sleep(CHECK_GAP)

                # Atualiza o dicionario global para a API
                with schedule_lock:
                    schedule.clear()
                    schedule.update(self.next_check)

                # Limpeza de dados antigos a cada 5 minutos (300s).
                # Remove registros mais velhos que CLEANUP_DAYS (configuravel via .env).
                # Isso evita que o banco SQLite cresca infinitamente com historico
                # de meses ou anos — a maioria dos casos so precisa dos ultimos 30 dias.
                if now - self.last_cleanup > 300:
                    self.last_cleanup = now
                    cutoff = (now_dt - timedelta(days=CLEANUP_DAYS)).isoformat()
                    with get_db() as conn:
                        conn.execute(
                            'DELETE FROM check_results WHERE checked_at < ?',
                            (cutoff,)
                        )

            except Exception as e:
                print(f"[Worker] Loop error: {e}")

            # Dorme 2s antes de verificar novamente
            time.sleep(2)

    def execute_check(self, m, now_iso):
        """
        Executa uma unica verificacao e salva o resultado no banco.
        Executado em sub-thread para nao travar o loop principal.
        """
        try:
            status, response_ms, error = run_check(m)

            with get_db() as conn:
                # Insere o resultado
                conn.execute(
                    'INSERT INTO check_results (monitor_id, status, response_time_ms, error, checked_at) '
                    'VALUES (?, ?, ?, ?, ?)',
                    (m['id'], status, response_ms, error, now_iso)
                )
                # Mantem no maximo MAX_RESULTS_PER_MONITOR resultados por monitor.
                # Usa OFFSET com LIMIT negativo (SQLite): pega os N mais recentes
                # e deleta tudo que vier depois (mais antigo que o N-esimo).
                # Ex: se MAX_RESULTS_PER_MONITOR=20000, mantem as 20.000 linhas
                # mais recentes e apaga o resto (libera espaco em disco).
                # Isso e uma rede de seguranca adicional — a limpeza por data
                # (CLEANUP_DAYS) ja remove registros antigos, mas este limite
                # extra protege contra picos de insercao com intervalo curto.
                conn.execute('''
                    DELETE FROM check_results WHERE id IN (
                        SELECT id FROM check_results WHERE monitor_id = ?
                        ORDER BY id DESC LIMIT -1 OFFSET ?
                    )
                ''', (m['id'], MAX_RESULTS_PER_MONITOR))

        except Exception as e:
            print(f"[Worker] Check error {m['name']}: {e}")
        finally:
            # Libera o semaforo para permitir a proxima verificacao
            self.semaphore.release()


# =============================================================================
# ROTAS PUBLICAS — Login e Logout (nao precisam de autenticacao)
# =============================================================================

@app.route('/login', methods=['GET', 'POST'])
def login():
    """
    Pagina de login.
    GET:  exibe o formulario
    POST: valida usuario/senha e cria sessao
    """
    error = None
    if request.method == 'POST':
        # --- Rate limiting: protecao contra brute-force ---
        client_ip = request.remote_addr or 'unknown'
        now_ts = time.time()
        # Limpa tentativas antigas fora da janela
        if client_ip in _login_attempts:
            _login_attempts[client_ip] = [
                t for t in _login_attempts[client_ip]
                if now_ts - t < LOGIN_RATE_WINDOW
            ]
        else:
            _login_attempts[client_ip] = []

        # Se excedeu o limite, bloqueia
        if len(_login_attempts.get(client_ip, [])) >= LOGIN_RATE_LIMIT:
            return render_template(
                'login.html',
                error='Muitas tentativas. Aguarde 5 minutos.'
            ), 429

        username = request.form.get('username', '')
        password = request.form.get('password', '')

        # Registra a tentativa (antes de validar para contar todas)
        _login_attempts[client_ip].append(now_ts)

        # Compara o hash da senha digitada com o hash armazenado
        if username == ADMIN_USER and \
           hashlib.sha256(password.encode()).hexdigest() == ADMIN_PASS_HASH:
            session['user'] = username
            session.permanent = True  # Sessao persiste apos fechar o navegador
            return redirect(url_for('dashboard'))

        error = 'Credenciais invalidas'

    return render_template('login.html', error=error)


@app.route('/logout')
def logout():
    """Remove a sessao e redireciona para o login."""
    session.clear()
    return redirect(url_for('login'))


@app.after_request
def add_security_headers(response):
    """
    Adiciona headers de seguranca em TODAS as respostas HTTP.
    - X-Content-Type-Options: evita MIME sniffing (browser interpretar arquivo como outro tipo)
    - X-Frame-Options: evita clickjacking (nao permite iframe de outros dominios)
    - Content-Security-Policy: restringe fontes de conteudo (mitiga XSS)
    - Referrer-Policy: controla informacao enviada no header Referer
    - Permissions-Policy: restringe APIs do navegador (geolocation, camera, etc.)
    """
    response.headers['X-Content-Type-Options'] = 'nosniff'
    response.headers['X-Frame-Options'] = 'DENY'
    response.headers['Content-Security-Policy'] = (
        "default-src 'self'; "
        "style-src 'self' 'unsafe-inline'; "
        "script-src 'self' 'unsafe-inline'; "
        "img-src 'self' data: https:; "
        "font-src 'self'; "
        "connect-src 'self'"
    )
    response.headers['Referrer-Policy'] = 'strict-origin-when-cross-origin'
    response.headers['Permissions-Policy'] = 'geolocation=(), camera=(), microphone=()'
    return response


@app.route('/')
@login_required
def dashboard():
    """
    Pagina principal do dashboard.
    Renderiza o template com a lista de tipos de verificacao disponiveis
    (usado pelo modal de 'Novo Monitor').
    """
    init_db()
    return render_template('dashboard.html', check_types=CHECK_TYPES)


# =============================================================================
# API REST — Endpoints para o frontend
# =============================================================================

@app.route('/api/monitors', methods=['GET'])
@login_required
def api_monitors():
    """Retorna a lista completa de monitores (sem resultados)."""
    with get_db() as conn:
        monitors = conn.execute('SELECT * FROM monitors ORDER BY id').fetchall()
    return jsonify([dict(m) for m in monitors])


@app.route('/api/monitors', methods=['POST'])
@login_required
def api_add_monitor():
    """
    Cria um novo monitor.
    Recebe JSON: { name, target, check_type, port? }
    Retorna: { id } com HTTP 201
    """
    data = request.get_json(force=True)
    name = data.get('name', '').strip()
    target = data.get('target', '').strip()
    check_type = data.get('check_type', 'ping')
    port = data.get('port')

    # Validacoes
    if not name:
        return jsonify({"error": "Nome e obrigatorio"}), 400
    if not target:
        return jsonify({"error": "Target e obrigatorio"}), 400
    if check_type not in CHECK_FUNCS:
        return jsonify({"error": "Tipo invalido"}), 400
    if check_type == 'port' and not port:
        return jsonify({"error": "Porta e obrigatoria para TCP Port"}), 400

    # Sanitiza o target para prevenir injecao de comando
    try:
        target = sanitize_target(target, check_type)
    except ValueError as e:
        return jsonify({"error": str(e)}), 400

    created = datetime.now(timezone.utc).isoformat()
    with get_db() as conn:
        cur = conn.execute(
            'INSERT INTO monitors (name, target, check_type, port, created_at) '
            'VALUES (?, ?, ?, ?, ?)',
            (name, target, check_type, port, created)
        )
        mid = cur.lastrowid  # ID gerado pelo banco

    return jsonify({"id": mid}), 201


@app.route('/api/monitors/<int:mid>', methods=['PUT'])
@login_required
def api_update_monitor(mid):
    """
    Atualiza um monitor existente.
    Endpoint chamado pelo frontend quando o usuario edita um monitor no modal.
    Recebe JSON: { name, target, check_type, port?, enabled? }
    Retorna: { status: "ok" } ou { error: "..." } com HTTP 400

    PUT e usado em vez de PATCH porque sempre enviamos o objeto completo.
    Se 'enabled' for enviado, atualiza tambem o status ativo/inativo.
    """
    data = request.get_json(force=True)  # Forca interpretacao como JSON
    name = data.get('name', '').strip()
    target = data.get('target', '').strip()
    check_type = data.get('check_type', 'ping')
    port = data.get('port')              # Opcional: so usado quando check_type='port'
    enabled = data.get('enabled')        # Opcional: se enviado, atualiza enabled

    # --- Validacoes (mesmas do POST) ---
    if not name:
        return jsonify({"error": "Nome e obrigatorio"}), 400
    if not target:
        return jsonify({"error": "Target e obrigatorio"}), 400
    if check_type not in CHECK_FUNCS:
        return jsonify({"error": "Tipo invalido"}), 400
    if check_type == 'port' and not port:
        return jsonify({"error": "Porta e obrigatoria para TCP Port"}), 400

    # Sanitiza o target para prevenir injecao de comando
    try:
        target = sanitize_target(target, check_type)
    except ValueError as e:
        return jsonify({"error": str(e)}), 400

    with get_db() as conn:
        if enabled is not None:
            # Se o campo enabled foi enviado, inclui na query
            conn.execute(
                'UPDATE monitors SET name=?, target=?, check_type=?, port=?, enabled=? WHERE id=?',
                (name, target, check_type, port, 1 if enabled else 0, mid)
            )
        else:
            # Senao, atualiza apenas os campos principais (mantem enabled atual)
            conn.execute(
                'UPDATE monitors SET name=?, target=?, check_type=?, port=? WHERE id=?',
                (name, target, check_type, port, mid)
            )
    return jsonify({"status": "ok"})


@app.route('/api/monitors/<int:mid>', methods=['DELETE'])
@login_required
def api_delete_monitor(mid):
    """Remove um monitor e todos os seus resultados."""
    with get_db() as conn:
        conn.execute('DELETE FROM check_results WHERE monitor_id = ?', (mid,))
        conn.execute('DELETE FROM monitors WHERE id = ?', (mid,))
    return jsonify({"status": "ok"})


@app.route('/api/monitors/<int:mid>/test', methods=['POST'])
@login_required
def api_test_monitor(mid):
    """
    Executa uma verificacao imediata em um monitor — sob demanda.
    Diferenca do worker: este endpoint NAO salva o resultado no banco.
    Apenas executa o check e retorna o status atual para o frontend.

    Usado pelo botao "Testar" (▶) no card do dashboard.
    Util para:
      - Verificar se um monitor esta respondendo AGORA (sem esperar o worker)
      - Depurar problemas de configuracao (tipo errado, alvo incorreto, etc.)
      - Validar conectividade apos alterar o monitor

    Retorna: { status, response_time_ms, error }
      - status: 'online' | 'offline' | 'degraded' | 'error'
      - response_time_ms: latencia em ms (ou null se falhou)
      - error: mensagem descritiva (ou null se ok)
    """
    with get_db() as conn:
        monitor = conn.execute(
            'SELECT * FROM monitors WHERE id = ?', (mid,)
        ).fetchone()

    if not monitor:
        return jsonify({"error": "Monitor nao encontrado"}), 404

    # Reusa a mesma funcao de check que o worker usa
    status, response_ms, error = run_check(monitor)

    return jsonify({
        "status": status,
        "response_time_ms": response_ms,
        "error": error
    })


@app.route('/api/monitors/<int:mid>/checks')
@login_required
def api_monitor_checks(mid):
    """Retorna os ultimos N resultados de um monitor (padrao: 60)."""
    limit = request.args.get('limit', 60, type=int)
    with get_db() as conn:
        checks = conn.execute(
            'SELECT * FROM check_results WHERE monitor_id = ? ORDER BY id DESC LIMIT ?',
            (mid, limit)
        ).fetchall()
    return jsonify([dict(c) for c in checks])


@app.route('/api/monitors/<int:mid>/uptime')
@login_required
def api_monitor_uptime(mid):
    """
    Calcula o percentual de uptime de um monitor nas ultimas N horas.
    Uptime = (checagens_online / total_checagens) * 100
    """
    hours = request.args.get('hours', 24, type=int)
    cutoff = (datetime.now(timezone.utc) - timedelta(hours=hours)).isoformat()

    with get_db() as conn:
        total = conn.execute(
            'SELECT COUNT(*) as c FROM check_results '
            'WHERE monitor_id = ? AND checked_at >= ?',
            (mid, cutoff)
        ).fetchone()['c']

        online = conn.execute(
            'SELECT COUNT(*) as c FROM check_results '
            'WHERE monitor_id = ? AND checked_at >= ? AND status = ?',
            (mid, cutoff, 'online')
        ).fetchone()['c']

    pct = round((online / total * 100), 1) if total > 0 else 0
    return jsonify({"uptime": pct, "total": total, "online": online})


@app.route('/api/summary')
@login_required
def api_summary():
    """
    Resumo geral: total de monitores, quantos estao online/offline/degraded.
    Usado pelo topo do dashboard para mostrar as metricas gerais.
    """
    with get_db() as conn:
        monitors = conn.execute(
            'SELECT id, name FROM monitors WHERE enabled = 1'
        ).fetchall()

    total = len(monitors)
    online = 0
    offline = 0
    degraded = 0

    # Para cada monitor, busca o status da ULTIMA verificacao
    for m in monitors:
        with get_db() as conn:
            last = conn.execute(
                'SELECT status FROM check_results WHERE monitor_id = ? ORDER BY id DESC LIMIT 1',
                (m['id'],)
            ).fetchone()

        if last:
            s = last['status']
            if s == 'online':
                online += 1
            elif s == 'offline':
                offline += 1
            elif s == 'degraded':
                degraded += 1

    return jsonify({
        "total": total,
        "online": online,
        "offline": offline,
        "degraded": degraded,
    })


@app.route('/api/dashboard')
@login_required
def api_dashboard():
    """
    Endpoint principal do dashboard.
    Retorna dados completos de todos os monitores, incluindo:
      - Ultimo resultado
      - Ultimos 60 resultados (para sparkline e historico)
      - Uptime 24h
      - Timestamp da proxima verificacao (para countdown)
    """
    with get_db() as conn:
        monitors = conn.execute('SELECT * FROM monitors ORDER BY id').fetchall()

    result = []
    for m in monitors:
        mid = m['id']

        # Ultimo resultado
        with get_db() as conn:
            last = conn.execute(
                'SELECT * FROM check_results WHERE monitor_id = ? ORDER BY id DESC LIMIT 1',
                (mid,)
            ).fetchone()

        # Ultimos 60 resultados (para sparkline + historico)
        with get_db() as conn:
            recent = conn.execute(
                'SELECT status, response_time_ms, checked_at '
                'FROM check_results WHERE monitor_id = ? ORDER BY id DESC LIMIT 60',
                (mid,)
            ).fetchall()

        item = dict(m)
        item['last_check'] = dict(last) if last else None
        item['recent_checks'] = [dict(c) for c in reversed(recent)]  # Ordem cronologica

        # Calcula uptime das ultimas 24h
        cutoff = (datetime.now(timezone.utc) - timedelta(hours=24)).isoformat()
        with get_db() as conn:
            total_24h = conn.execute(
                'SELECT COUNT(*) as c FROM check_results '
                'WHERE monitor_id = ? AND checked_at >= ?',
                (mid, cutoff)
            ).fetchone()['c']
            online_24h = conn.execute(
                'SELECT COUNT(*) as c FROM check_results '
                'WHERE monitor_id = ? AND checked_at >= ? AND status = ?',
                (mid, cutoff, 'online')
            ).fetchone()['c']

        item['uptime_24h'] = round(
            (online_24h / total_24h * 100), 1
        ) if total_24h > 0 else 0

        item['total_checks_24h'] = total_24h

        # Proxima verificacao prevista (para o contador regressivo no frontend)
        with schedule_lock:
            nxt = schedule.get(mid)
        item['next_check_at'] = nxt  # Timestamp UNIX ou None

        result.append(item)

    return jsonify(result)


@app.route('/api/hardware')
@login_required
def api_hardware():
    """Retorna status atual do hardware da maquina (CPU, RAM, Disco, Rede)."""
    cpu = psutil.cpu_percent(interval=0)
    ram = psutil.virtual_memory().percent
    disk = psutil.disk_usage('/').percent
    net = psutil.net_io_counters()

    return jsonify({
        "cpu": cpu,
        "ram": ram,
        "disk": disk,
        "net_sent_mb": round(net.bytes_sent / 1048576, 1),  # Converte bytes para MB
        "net_recv_mb": round(net.bytes_recv / 1048576, 1),
    })


# =============================================================================
# STARTUP — Inicializacao do servidor
# =============================================================================

if __name__ == '__main__':
    # Inicializa o banco de dados (cria tabelas se necessario)
    init_db()

    # Aquecimento do psutil: a primeira chamada de cpu_percent() sempre retorna 0
    psutil.cpu_percent(interval=0.1)

    # Inicia o worker em background (thread daemon)
    MonitorWorker().start()

    # Configuracoes do servidor via ambiente (.env)
    host = os.environ.get('HOST', '127.0.0.1')
    port = int(os.environ.get('PORT', 5000))
    debug = os.environ.get('DEBUG', '').lower() in ('1', 'true', 'yes')

    print(f"[Monito] Servidor em http://{host}:{port}")
    print(f"[Monito] Usuario: {ADMIN_USER}")
    print(f"[Monito] Verificacoes a cada {CHECK_INTERVAL}s (max {MAX_CONCURRENT_CHECKS} simultaneas)")

    # threaded=True: Flask usa multiplas threads para atender requisicoes simultaneas
    app.run(host=host, port=port, debug=debug, threaded=True)
