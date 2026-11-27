# Wazuh CTF - Solve script

Script Python qui lit les alertes Wazuh (raw.txt), filtre la chaîne
ATTACK-ALPHA, extrait les fragments base64 et reconstruit le flag.

## Utilisation
python3 solve.py

## Résultat
- 1117 alertes lues
- 28 alertes dans la chaîne ATTACK-ALPHA
- 5 fragments assemblés puis décodés en base64
