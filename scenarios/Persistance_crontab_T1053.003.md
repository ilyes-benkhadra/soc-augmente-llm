# Documentation de l'attaque par Persistance Linux : crontab (T1053.003)

> Lab SOC Wazuh — réseau 192.168.22.0/24 — cible : Victim-linux (Ubuntu)
> Rejouée le 2026-12-13 — début 15:46:25 / fin 15:52:24.

---

## 1. Contexte

- Machine cible: Victim-linux (Ubuntu), agent Wazuh installé
- Attaquant: Kali
- Hypothèse : l'attaquant dispose déjà d'un accès à un compte non privilégié(`labuser`, uid=1001) — ex. via phishing ou credentials faibles. Cette fiche couvre l'étape persistance, pas l'accès initial.
- Objectif attaquant : se réinstaller durablement sur la machine pour survivre à un reboot / à une fermeture de session, sans avoir besoin de root.
- Objectif SOC : vérifier que Wazuh détecte la pose d'une tâche cron, identifier les angles morts, et mesurer l'apport du LLM (Qwen) en corrélation/enrichissement.

## 2. La technique

Cron est le planificateur de tâches de Linux. Un attaquant y dépose une commande qui sera relancée automatiquement (ici : toutes les minutes). Plusieurs emplacements existent ; le choix dépend du niveau de privilège :

| Emplacement | Privilège requis | Remarque |
|---|---|---|
| `/var/spool/cron/crontabs/<user>` | utilisateur (via `crontab -e`) | chemin utilisé dans cette fiche (Ubuntu/Debian) |
| `/etc/cron.d/` | root | variante privilégiée (post-escalade — cf. Fiche 1) |
| `/etc/crontab`, `/etc/cron.{hourly,daily,weekly,monthly}/` | root | variantes privilégiées |

### Payload (inoffensif, mais de forme réaliste)

Un beacon bidon : écrit la sortie de `id` dans un fichier caché toutes les minutes.

```
* * * * * /usr/bin/id >> /tmp/.sysupdate 2>&1
```

## 3. Prérequis d'instrumentation (avant l'attaque)

>  À faire avant de jouer l'attaque, puis valider par un test neutre. S'ajoute à l'instrumentation de la Fiche 1.

### FIM (syscheck) — bloc `<syscheck>` de `/var/ossec/etc/ossec.conf` (Victim-linux)

```xml
<!-- Persistance cron (T1053.003) -->
<directories check_all="yes" realtime="yes" report_changes="yes">/etc/crontab</directories>
<directories check_all="yes" realtime="yes" report_changes="yes">/etc/cron.d</directories>
<directories check_all="yes" realtime="yes" report_changes="yes">/etc/cron.hourly</directories>
<directories check_all="yes" realtime="yes" report_changes="yes">/etc/cron.daily</directories>
<directories check_all="yes" realtime="yes" report_changes="yes">/etc/cron.weekly</directories>
<directories check_all="yes" realtime="yes" report_changes="yes">/etc/cron.monthly</directories>
<directories check_all="yes" realtime="yes" report_changes="yes">/var/spool/cron/crontabs</directories>
```

`report_changes="yes"` → journalise la ligne cron ajoutée (utile pour l'enrichissement LLM).

### auditd — ajout à `/etc/audit/rules.d/lab.rules` (Victim-linux)

```
# Persistance cron (T1053.003)
-w /etc/crontab -p wa -k cron_persist
-w /etc/cron.d/ -p wa -k cron_persist
-w /etc/cron.hourly/ -p wa -k cron_persist
-w /etc/cron.daily/ -p wa -k cron_persist
-w /etc/cron.weekly/ -p wa -k cron_persist
-w /etc/cron.monthly/ -p wa -k cron_persist
-w /var/spool/cron/crontabs/ -p wa -k cron_persist
-w /usr/bin/crontab -p x -k cron_cmd
```

Chargement + redémarrage :
```bash
sudo augenrules --load
sudo auditctl -l | grep cron        # vérifier les 8 règles
sudo systemctl restart auditd
sudo systemctl restart wazuh-agent
```

### Test neutre de validation (ne pas sauter)

```bash
sudo touch /etc/cron.d/zz_fim_test && sleep 2 && sudo rm -f /etc/cron.d/zz_fim_test
su - labuser -c 'crontab -l'
```
Attendu dans Wazuh : FIM `554` (ajout) puis `553` (suppression) ; events auditd portant la clé `cron_persist`.

## 4. Exploitation (depuis Kali)

```bash
# 1. Accès au compte non privilégié
ssh labuser@192.168.22.<ip_victim>        # mot de passe de lab (hors dépôt)

# 2. Noter l'heure de début
date '+%Y-%m-%d %H:%M:%S'

# 3. Poser la persistance (sans ouvrir d'éditeur → reproductible)
(crontab -l 2>/dev/null; echo '* * * * * /usr/bin/id >> /tmp/.sysupdate 2>&1') | crontab -

# 4. Vérifier
crontab -l                                # affiche la ligne posée
sleep 65; ls -la /tmp/.sysupdate          # le fichier apparaît => la tâche s'exécute
cat /tmp/.sysupdate                        # sortie répétée de 'id' => exécution confirmée

# 5. Noter l'heure de fin
date '+%Y-%m-%d %H:%M:%S'
```

> Prérequis : `labuser` doit être autorisé à utiliser cron (pas de blocage par `/etc/cron.allow`).

## 5. MITRE ATT&CK

- T1053.003 — Scheduled Task/Job : Cron (tactiques Persistence + Execution)
- (chaîne) T1078 — Valid Accounts (accès initial présupposé)
- (chaîne possible) T1548.003 — depuis un accès root obtenu via la Fiche 1 → variante `/etc/cron.d`

## 6. Détection observée dans Wazuh (run du 2026-12-13)

| Événement | Source | Résultat observé |
|---|---|---|
| Création de `/var/spool/cron/crontabs/labuser` | FIM (syscheck) |  `rule.id` 554 « File added », level 5, à 15:46:39 (~14 s après l'install) |
| Suppression (nettoyage) de `.../crontabs/labuser` | FIM (syscheck) | `rule.id` 553 « File deleted », level 7, à 16:10:39 |
| Écriture du dossier crontabs | auditd `cron_persist` |  non détecté à l'heure de l'attaque — seuls apparaissent les events `80705` « Configuration changed » du chargement des règles (14:14) |
| Exécution du binaire `crontab` | auditd `cron_cmd` | non détecté à l'heure de l'attaque (idem, seuls les `80705` du chargement) |
| Exécution récurrente du beacon (`id` en uid=1001) | auditd `execve` (`root_exec`) | non détecté : la règle `execve` est filtrée `-F euid=0`, le beacon tourne en non-root |

Conclusion détection : l'installation de la persistance est détectée de façon fiable par le FIM
 (c'est le signal à retenir). En revanche auditd n'a pas produit d'alerte exploitable sur l'écriture/exécution réelle, et l'exécution récurrente est un angle mort complet.

> Pistes pour les angles morts auditd (à tester lors d'un prochain run) :
> - l'écriture du spool via `crontab` se fait par fichier temporaire + rename, ce qui peut échapper au watch `-w .../crontabs/` ; une règle syscall ciblée (`-S rename,renameat,openat` sur le chemin) serait à évaluer.
> - pour l'exécution du beacon : une règle `execve` sans filtre `euid=0`, ou un FIM/alerte sur l'apparition de `/tmp/.sysupdate`.

## 7. Gaps d'analyse → rôle du LLM (Qwen)

- Qualification du contenu : avec `report_changes`, le FIM remonte la ligne `* * * * * /usr/bin/id >> /tmp/.sysupdate`. Wazuh ne sait pas si c'est légitime. → Qwen lit la ligne cron et classe : fréquence suspecte (chaque minute), sortie vers un fichier caché (`/tmp/.sysupdate`), verdict « persistance probable ».
- Comblement de l'angle mort exécution : Wazuh ne voit pas le beacon tourner (non-root). → Qwen peut corréler « nouvelle tâche cron posée » + « fichier caché créé dans /tmp » comme une chaîne unique, même sans event d'exécution.
- Enrichissement MITRE : mapper automatiquement l'alerte FIM vers T1053.003 et l'expliquer en langage naturel pour l'analyste N1.
- Recommandation : proposer la remédiation (`crontab -r` pour labuser, suppression du beacon) directement dans l'alerte enrichie.

## 8. Checklist d'exécution

- [x] Snapshot Proxmox de Victim-linux **avant** manipulation (`avant-persist-cron`)
- [x] FIM cron configuré + agent redémarré
- [x] Règles auditd cron chargées (`auditctl -l` OK)
- [x] Test neutre validé (FIM 554/553 + clé auditd)
- [x] Persistance posée par `labuser` → `crontab -l` OK + beacon actif
- [x] Heures début/fin notées (15:46:25 → 15:52:24)
- [x] Alerte Wazuh retrouvée (FIM 554 sur `/var/spool/cron/crontabs/labuser`)
- [x] Angles morts identifiés (auditd écriture/exécution)
- [ ] Captures / export de l'alerte pour analyse LLM
- [x] Nettoyage de la tâche cron (cf. §9) — FIM 553 confirmé à 16:10:39

## 9. Rollback / nettoyage

Méthode ciblée recommandée (conserve l'instrumentation) — en tant que `labuser` :

```bash
crontab -r                 # supprime la crontab de labuser
crontab -l                 # attendu : "no crontab for labuser"
rm -f /tmp/.sysupdate      # supprime le faux beacon (attention au point !)
```

Vérif SOC : le `crontab -r` génère une alerte FIM `553` « File deleted » sur `/var/spool/cron/crontabs/labuser` (confirme la boucle complète).

> Ne pas utiliser le snapshot `avant-persist-cron` pour le nettoyage : il a été pris avant l'instrumentation cron (FIM + règles auditd), donc un rollback ferait perdre cette config. Le garder uniquement comme filet « remise à zéro totale » en cas de problème.
