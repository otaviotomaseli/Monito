"""
Escaneia o banco memoria.db e exibe o historico completo da conversa.
Uso: python escanear_memoria.py
     python escanear_memoria.py --texto   (formato texto puro para copiar)
     python escanear_memoria.py --json    (formato JSON para processamento)
"""

import sqlite3
import sys
import json

db = sqlite3.connect('memoria.db')
db.row_factory = sqlite3.Row

rows = db.execute('SELECT id, papel, conteudo, criado_em FROM conversa ORDER BY id').fetchall()
db.close()

if not rows:
    print("Banco de memoria vazio.")
    sys.exit(0)

modo = 'formatado'
if len(sys.argv) > 1:
    modo = sys.argv[1].lstrip('-')

if modo == 'json':
    data = [{'id': r['id'], 'papel': r['papel'], 'conteudo': r['conteudo'], 'criado_em': r['criado_em']} for r in rows]
    print(json.dumps(data, ensure_ascii=False, indent=2))

elif modo == 'texto':
    for r in rows:
        prefixo = 'USER:' if r['papel'] == 'user' else 'AI:'
        print(f"{prefixo} {r['conteudo']}\n")

else:
    print(f"{'='*60}")
    print(f"  MONITO — MEMORIA DA CONVERSA")
    print(f"  {len(rows)} mensagens registradas")
    print(f"{'='*60}\n")
    for r in rows:
        emoji = '👤' if r['papel'] == 'user' else '🤖'
        print(f"{emoji} [{r['papel'].upper()}] {r['conteudo']}")
        print()
