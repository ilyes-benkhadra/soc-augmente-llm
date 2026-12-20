# SOC augmenté par un LLM local — détection d'attaques (Wazuh + Security Onion + Qwen)

Projet d'application en école d'ingénieurs. Un petit SOC de laboratoire qui détecte des attaques connues et qui s'appuie sur un LLM local (Qwen) pour trier les alertes : vrai positif ou faux positif, priorité, technique MITRE ATT&CK, explication pour l'analyste.

> Projet de groupe. Ce dépôt en est un miroir public et anonymisé.

## L'idée

On monte un SOC complet en lab isolé : des machines victimes (Linux, Windows), une machine d'attaque (Kali), un SIEM côté hôte (Wazuh) et une sonde réseau (Security Onion, avec Suricata et Zeek). On rejoue des attaques connues, on vérifie qu'elles sont détectées, puis on envoie les alertes à un LLM local pour les enrichir et les trier. On mesure ensuite si le LLM est fiable : justesse du verdict, hallucinations, temps gagné, robustesse à un texte piégé dans un log.

L'angle défendu tout au long du projet : **aucune sonde ne voit tout**. Wazuh voit ce qui se passe sur l'hôte (commandes, fichiers, logs applicatifs) mais pas le trafic réseau ; Security Onion voit le réseau mais pas une modification locale. C'est leur **combinaison** qui couvre une chaîne d'attaque entière.

## Architecture du laboratoire

![Schéma réseau du laboratoire](infra/schema-reseau.svg)

Réseau de labo isolé (`192.168.22.0/24`, sans passerelle) : Kali (attaquant), victime Linux, victime Windows, Wazuh et la sonde Security Onion. Le serveur Qwen et l'accès d'administration sont sur le réseau de l'école.

## Ma contribution

Sur ce projet, je me suis occupé d'écrire des règles de détection et de rejouer des attaques pour les valider. Par exemple : une règle Wazuh qui détecte l'exploitation Log4Shell (CVE-2021-44228) dans les logs applicatifs, et la détection d'un reverse shell Linux via auditd. Le détail des règles et de leur méthode de test est dans [`infra/wazuh/`](infra/wazuh/), et les scénarios d'attaque dans [`scenarios/`](scenarios/). Le reste du projet a été réalisé en groupe.

## Structure du dépôt

| Dossier | Contenu |
|---|---|
| `infra/` | Labo : règles Wazuh, configuration auditd, schéma réseau |
| `scenarios/` | Attaques rejouées et fiches de détection (reverse shell, Log4Shell, cron, EternalBlue) |
| `data/` | Alertes exportées et étiquettes (vérité terrain) — *à venir* |
| `pipeline/` | Code d'appel au LLM Qwen et format de sortie — *à venir* |
| `eval/` | Métriques et comparaisons — *à venir* |
| `report/` | Rapport final et soutenance — *à venir* |

## Technologies

Wazuh 4.14, auditd, Security Onion 2.4 (Suricata, Zeek, Elasticsearch), Docker, Proxmox, Kali, Qwen (LLM local), Python. Attaques de référence inspirées d'Atomic Red Team et de captures publiques (SANS ISC).

## Note

**Projet en cours : il n'est pas encore terminé.** Certaines parties (pipeline LLM, évaluation, rapport) sont encore à faire et marquées *à venir* ci-dessus.

Lab strictement isolé, à but pédagogique. Les adresses IP sont celles d'un réseau privé de laboratoire. Aucun secret (mot de passe, clé, jeton) n'est versionné.
