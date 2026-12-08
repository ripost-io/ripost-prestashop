# Ripost pour PrestaShop

Module de connexion à [Ripost](https://ripost.io), la plateforme qui maintient et
sécurise votre boutique : Tanguy, l'agent IA, surveille la boutique, prépare les
correctifs sur une préproduction et les applique avec sauvegarde et retour arrière.

Compatible PrestaShop 1.6.1 à 9.x.

## Installation

1. Téléchargez `ripost.zip` depuis la dernière version publiée de ce dépôt, ou
   depuis votre espace client [app.ripost.io](https://app.ripost.io).
2. Back-office PrestaShop → Modules → Gestionnaire de modules → Installer un
   module : déposez `ripost.zip`.
3. Configurez le module : saisissez la clé API `rp_…` donnée par votre espace client.

## Sécurité

- Les appels de la plateforme vers la boutique sont signés (HMAC-SHA256, horodatage,
  nonce à usage unique). Une requête non signée reçoit une réponse 404.
- Les secrets sont chiffrés sur le serveur.
- Les clés de votre bucket S3 ne quittent jamais la boutique.

## Développement

```
./build.sh                      # ripost.zip
for t in tests/test_*.php; do php "$t"; done
```

Licence MIT, voir [LICENSE](LICENSE).
