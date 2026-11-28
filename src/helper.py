# Helper broker MSAL embarque dans mozaic-broker (charge via include_str!,
# lance avec `python3 -`). Le Rust ne parle jamais directement a Microsoft.
#
# Contrat :
#   argv   = <action> <client_id> <authority> <scope> [account]
#   action = login | refresh | doctor
#   stdout = UNE seule ligne JSON :
#     login/refresh -> {"access_token": "...", "refresh_token": "..."?,
#                       "expires_in": <secondes>}
#     doctor        -> {"msal_version": "...", "broker_ok": bool, "detail": "..."}
#   stderr = logs MSAL / erreurs (le CLI les assainit et tronque) ; aucun
#            secret ne doit y finir (fail-closed).
#   exit   = 0 OK, 2 usage, 10 msal absent, 11 init broker KO,
#            12 aucun compte broker, 13 silent KO, 14 pas de resultat,
#            15 broker a refuse (error/error_description, assainis cote CLI).
#
# Broker macOS : msal >= 1.31.0 + extra `msal[broker]`, kwarg
# enable_broker_on_mac=True, Company Portal installe requis (PRT).
# Source : learn.microsoft.com/entra/msal/python/advanced/macos-broker

import json
import sys
import time


def fail(code, msg, error=""):
    # Jamais de token dans un message d'erreur ; tronque defensivement.
    sys.stderr.write(str(msg)[:800] + "\n")
    # Ligne structurée : SEULE chose que le CLI affichera (champ "error" seul,
    # jamais le texte libre ci-dessus — un helper compromis ne doit pas pouvoir
    # exfiltrer via ses messages d'erreur).
    sys.stderr.write(
        "MOZAIC_BROKER_ERR " + json.dumps({"code": code, "error": str(error)[:64]}) + "\n"
    )
    sys.stderr.flush()
    sys.exit(code)


def main():
    if len(sys.argv) < 5:
        fail(2, "usage: action client_id authority scope [account]")
    action, client_id, authority, scope = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4]
    account = sys.argv[5] if len(sys.argv) > 5 else None
    scopes = scope.split()
    try:
        import msal
    except ImportError:
        fail(10, 'msal absent — pip install "msal[broker]>=1.31,<2"')

    if action == "doctor":
        broker_ok = True
        detail = ""
        try:
            msal.PublicClientApplication(
                "00000000-0000-0000-0000-000000000000",
                authority="https://login.microsoftonline.com/common",
                enable_broker_on_mac=True,
            )
        except ImportError as e:
            broker_ok = False
            detail = str(e)
        except Exception as e:  # Company Portal absent, etc.
            broker_ok = False
            detail = str(e)
        sys.stdout.write(
            json.dumps(
                {
                    "msal_version": getattr(msal, "__version__", "inconnu"),
                    "broker_ok": broker_ok,
                    "detail": detail,
                }
            )
            + "\n"
        )
        sys.stdout.flush()
        return

    try:
        app = msal.PublicClientApplication(
            client_id, authority=authority, enable_broker_on_mac=True
        )
    except Exception as e:
        fail(11, "init broker: %s" % e)

    comptes = app.get_accounts(username=account) if account else app.get_accounts()
    result = None
    if action == "refresh":
        if not comptes:
            fail(12, "aucun compte broker pour ce login — fais login d'abord")
        result = app.acquire_token_silent(scopes, account=comptes[0])
        if not result:
            fail(13, "acquire_token_silent via PRT a echoue — relance login")
    elif action == "login":
        if comptes:
            result = app.acquire_token_silent(scopes, account=comptes[0])
        if not result:
            result = app.acquire_token_interactive(
                scopes,
                account=comptes[0] if comptes else None,
                prompt=None if comptes else "select_account",
            )
    else:
        fail(2, "action inconnue: %s" % action)

    if not result:
        fail(14, "pas de resultat")
    if "access_token" not in result:
        fail(
            15,
            "broker refuse: %s %s"
            % (result.get("error", "?"), result.get("error_description", "")),
            error=result.get("error", "?"),
        )
    expires_on = result.get("expires_on")
    try:
        expires_in = max(0, int(expires_on - time.time())) if expires_on else 3600
    except Exception:
        expires_in = 3600
    out = {"access_token": result["access_token"], "expires_in": expires_in}
    if result.get("refresh_token"):
        out["refresh_token"] = result["refresh_token"]
    sys.stdout.write(json.dumps(out) + "\n")
    sys.stdout.flush()


main()
