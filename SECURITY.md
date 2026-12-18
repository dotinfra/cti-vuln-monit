# Politique de sécurité

## Versions soutenues

| Version | Support de sécurité |
| --- | --- |
| Dernière version SemVer publiée dans [GitHub Releases](https://github.com/dotinfra/cti-vuln-monit/releases) | Oui |
| Versions antérieures | Non |
| Branche `main` | Correctifs destinés à la prochaine version |

Les correctifs sont publiés dans une nouvelle version SemVer. Déployez ensemble l’image GHCR et le chart Helm correspondant à cette version.

## Signaler une vulnérabilité

Utilisez le [signalement privé GitHub](https://github.com/dotinfra/cti-vuln-monit/security/advisories/new). N’ouvrez pas d’issue publique pour une vulnérabilité non corrigée.

Incluez dans le rapport :

- la version de l’application, du chart Helm et de l’image concernée ;
- le mode de déploiement et la configuration non sensible utile ;
- une description du problème et de son impact ;
- les étapes minimales pour le reproduire ;
- les journaux et preuves nécessaires, sans secrets ni données personnelles.

Testez uniquement votre propre instance ou un environnement local. N’accédez pas aux données d’autres utilisateurs et ne dégradez pas un service.

## Périmètre

Les signalements peuvent concerner :

- l’application Python et ses API REST, GraphQL et MCP ;
- l’authentification par jeton et la validation HMAC des webhooks ;
- les connecteurs, l’ingestion SBOM et les appels sortants ;
- l’exposition de secrets, les injections et les attaques SSRF ;
- le Dockerfile, le chart Helm et les workflows GitHub Actions ;
- la chaîne de construction et de publication des releases.

Les CVE collectées depuis NVD, CISA KEV, OSV.dev, CERT-FR ou les autres sources concernent les produits surveillés. Elles ne sont pas des vulnérabilités de `cti-vuln-monit`. Un faux positif ou une erreur de priorité sans impact de sécurité ne constitue pas non plus un rapport de vulnérabilité.

Pour une dépendance tierce, démontrez son impact dans ce projet. Sinon, signalez le problème au projet amont. Dependabot suit déjà les dépendances Python, Docker, GitHub Actions et Helm.

## Traitement et divulgation

Les objectifs de traitement sont :

- accuser réception sous 7 jours ouvrés ;
- donner un premier retour sous 30 jours ouvrés ;
- évaluer la reproductibilité, l’impact et les versions affectées ;
- communiquer le correctif prévu ou la raison d’une clôture ;
- publier un avis de sécurité GitHub après le correctif.

Ces objectifs ne constituent pas un SLA contractuel. Merci de garder le rapport confidentiel jusqu’à la publication du correctif. Le rapporteur est crédité dans l’avis, sauf s’il souhaite rester anonyme.
