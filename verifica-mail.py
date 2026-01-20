import whoisdomain as whois
import dns.resolver
import socket
import datetime
import ssl
import idna
import os
import itertools
from cryptography import x509
from cryptography.hazmat.backends import default_backend
from concurrent.futures import ThreadPoolExecutor, as_completed

# ================= 1. ANALYZER ENGINE (FIXED WHOIS PRINT) =================

class SecurityAnalyzer:
    """
    Esegue l'audit tecnico e compila i motivi del rischio.
    FIX: Ora stampa sempre il risultato WHOIS, anche in caso di errore.
    """
    @staticmethod
    def audit(domain, is_clone=False):
        score = 0
        logs = []
        reasons = [] 
        
        # 0. PENALITÀ CLONE
        if is_clone:
            score += 5
            reasons.append("IMITAZIONE VISIVA (Omografo/Typosquatting)")

        # 1. DNS Resolution
        try:
            dns.resolver.resolve(domain, 'A')
            logs.append(f"    [+] [DNS]    Dominio Attivo (IP Risolto)")
        except:
            logs.append(f"    [-] [DNS]    Risoluzione Fallita (+3)")
            score += 3
            reasons.append("DOMINIO NON RAGGIUNGIBILE (DNS Error)")

        # 2. WHOIS / Età (CORRETTO: ORA STAMPA SEMPRE)
        try:
            w = whois.query(domain)
            if w and w.creation_date:
                # Gestione date multiple (alcuni registrar restituiscono una lista)
                creation_date = w.creation_date[0] if isinstance(w.creation_date, list) else w.creation_date
                
                # Calcolo età
                if isinstance(creation_date, datetime.datetime):
                    age = (datetime.datetime.now() - creation_date).days
                    date_str = creation_date.strftime('%Y-%m-%d')
                    
                    # STAMPA IL DATO
                    logs.append(f"    [+] [WHOIS]  Creato il: {date_str} (Età: {age} gg)")
                    
                    if age < 30:
                        logs.append(f"    [!] [WHOIS]  ⚠️ APPENA REGISTRATO (+5)")
                        score += 5
                        reasons.append(f"SITO NEONATO ({age} giorni) - Altissimo Rischio")
                    elif age < 180:
                        logs.append(f"    [!] [WHOIS]  ⚠️ Dominio Giovane (+3)")
                        score += 3
                        reasons.append("DOMINIO GIOVANE (< 6 mesi)")
                else:
                    logs.append(f"    [?] [WHOIS]  Formato data sconosciuto")
            else:
                logs.append(f"    [-] [WHOIS]  Dati di registrazione nascosti/assenti (+2)")
                score += 2
                reasons.append("WHOIS PRIVATO O ASSENTE")
        except Exception as e:
            # FIX: Ora stampiamo l'errore invece di ignorarlo
            logs.append(f"    [-] [WHOIS]  Errore connessione database: {str(e)} (+1)")
            score += 1

        # 3. SSL / HTTPS
        try:
            ctx = ssl.create_default_context()
            with socket.create_connection((domain, 443), timeout=2.0) as sock:
                with ctx.wrap_socket(sock, server_hostname=domain):
                    logs.append(f"    [+] [SSL]    Certificato HTTPS Valido")
        except:
            logs.append(f"    [-] [SSL]    Non sicuro/Mancante (+2)")
            score += 2
            reasons.append("NESSUNA CIFRATURA SSL (Connessione non sicura)")

        return {"score": score, "logs": logs, "reasons": reasons}

# ================= 2. GENERATORE COMBINATORIO =================

class HomographGenerator:
    """Genera tutte le possibili varianti visive."""
    GLYPHS = {
        'a': ['a', 'а'], 'e': ['e', 'е'], 'i': ['i', 'і'], 'o': ['o', 'о'],
        'p': ['p', 'р'], 'c': ['c', 'с'], 'x': ['x', 'х'], 'y': ['y', 'у'],
        'g': ['g', 'ɡ']
    }

    @classmethod
    def get_all_variants(cls, domain):
        if '.' not in domain: return []
        name, tld = domain.rsplit('.', 1)
        char_lists = [cls.GLYPHS.get(c.lower(), [c]) for c in name]
        all_names = [''.join(comb) for comb in itertools.product(*char_lists)]
        # Rimuoviamo il dominio originale dalla lista dei cloni
        return [f"{n}.{tld}" for n in all_names if f"{n}.{tld}" != domain]

# ================= 3. MOTORE DI SICUREZZA =================

class SecurityEngine:
    def __init__(self):
        self.analyzer = SecurityAnalyzer()

    def run_full_hunt(self, target):
        print(f"\n" + "█"*80)
        print(f"  ANALISI TARGET: {target.upper()}")
        print("█"*80)

        # PARTE 1: Analisi del dominio inserito
        res = self.analyzer.audit(target, is_clone=False)
        
        # Stampa i log (Qui vedrai il WHOIS sicuro)
        for log in res["logs"]: 
            print(log)
        
        verdict = "SICURO 🟢" if res["score"] < 5 else "SOSPETTO 🟡" if res["score"] < 10 else "PERICOLOSO 🔴"
        print(f"  --> VERDETTO: {verdict} (Rischio: {res['score']})")
        
        if res['reasons']:
            print(f"  ⚠️  MOTIVI RISCHIO: {', '.join(res['reasons'])}")

        # PARTE 2: Generazione e Caccia ai Cloni
        print(f"\n[*] Generazione varianti omografe in corso...")
        variants = HomographGenerator.get_all_variants(target)
        print(f"[*] Test DNS su {len(variants)} varianti (Pazientare)...")
        
        active_clones = []
        with ThreadPoolExecutor(max_workers=30) as executor:
            future_to_v = {executor.submit(dns.resolver.resolve, v, 'A'): v for v in variants}
            for f in as_completed(future_to_v):
                try:
                    f.result()
                    v = future_to_v[f]
                    active_clones.append(v)
                except: pass

        # PARTE 3: Analisi profonda dei cloni attivi
        if active_clones:
            print(f"\n🚨 ALERT: Trovati {len(active_clones)} CLONI ATTIVI registrati da terzi!")
            print("-" * 80)
            
            for clone in active_clones:
                puny = idna.encode(clone).decode()
                print(f"  > CLONE RILEVATO: {clone} ({puny})")
                
                # Analisi specifica del clone
                c_res = self.analyzer.audit(clone, is_clone=True)
                c_score = c_res["score"]
                
                c_verdict = "PERICOLOSO 🔴" if c_score >= 8 else "SOSPETTO 🟡"
                
                for log in c_res["logs"]: print(log)
                print(f"    --> VERDETTO: {c_verdict} (Rischio: {c_score})")
                
                # Spiegazione dettagliata
                print(f"    ⚠️  PERCHÉ È {c_verdict}?")
                for reason in c_res["reasons"]:
                    print(f"       • {reason}")
                print("-" * 40)
        else:
            print(f"\n✅ PULITO: Nessuna variante omografa attiva trovata.")
        
        print("\n" + "█"*80)

# ================= 4. INTERFACCIA APP =================

class ScannerApp:
    def __init__(self):
        self.engine = SecurityEngine()

    def process_file(self):
        script_dir = os.path.dirname(os.path.abspath(__file__))
        print(f"\n📂 Cartella corrente: {script_dir}")
        file_name = input("Nome del file (es. lista.txt): ").strip().replace('"', '')
        full_path = os.path.join(script_dir, file_name)

        if os.path.exists(full_path):
            try:
                with open(full_path, "r", encoding="utf-8") as f:
                    domains = [line.strip() for line in f if line.strip()]
                
                print(f"\n🚀 CARICATI {len(domains)} DOMINI.")
                for i, d in enumerate(domains, 1):
                    print(f"\n>>> ELABORAZIONE {i}/{len(domains)} <<<")
                    self.engine.run_full_hunt(d)
                print("\n✅ SCANSIONE COMPLETATA.")
            except Exception as e:
                print(f"❌ Errore file: {e}")
        else:
            print(f"❌ File non trovato.")

    def menu(self):
        while True:
            print("\n🛡️  DOMAIN SECURITY PRO v16.0")
            print("1. Scansione Singola (Dominio/Email)")
            print("2. Scansione Lista da File")
            print("3. Esci")
            choice = input("Opzione: ").strip()
            if choice == "1":
                domain = input("Inserisci dominio: ").strip()
                if domain: self.engine.run_full_hunt(domain)
            elif choice == "2":
                self.process_file()
            elif choice == "3":
                break

if __name__ == "__main__":
    ScannerApp().menu()