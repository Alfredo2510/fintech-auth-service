# Fintech Auth Service

**Servidor de autorización OAuth 2.0 / OpenID Connect con passkeys, y una API de billetera que autoriza con tokens JWT, scopes, roles y autenticación escalonada (step-up).**

> 🇺🇸 [Read in English](README.md)

Proyecto **2 de 11** de mi serie *Fintech Backend*. Este cubre **autenticación y autorización**.

![Login](docs/images/login.png)

## Qué demuestra

| Tema | Implementación |
|---|---|
| **OAuth 2.0** | Authorization Code + **PKCE** obligatorio para la app web, **Client Credentials** para un proceso backend, refresh tokens con **rotación y detección de reuso**, revocación e introspección |
| **OpenID Connect** | Discovery, JWKS, ID tokens, `nonce`, `acr` / `amr`, userinfo, logout |
| **JWT** | Access tokens RFC 9068 (`at+jwt`, ES256, 10 min) validados por la API sin llamar al servidor, con JWKS en caché; procedimiento de rotación de llaves |
| **Passkeys (WebAuthn)** | Registro e inicio de sesión sin escribir correo, verificación de usuario obligatoria, retos de un solo uso, contador de firmas |
| **Autorización** | Scopes, RBAC (roles), ABAC (solo tu billetera), tokens de usuario vs de máquina, **step-up (RFC 9470)** para pagos grandes |
| **Seguridad del login** | Hash scrypt, política de contraseñas tipo NIST, comparación en tiempo constante, límite de intentos, CSRF, CSP estricta |
| **Pruebas** | 31 pruebas, incluido un **autenticador WebAuthn por software** y ataques simulados (token alterado, `alg:none`, ID token como access token, sitio de phishing) |

## Cómo correrlo

```bash
git clone https://github.com/Alfredo2510/fintech-auth-service.git
cd fintech-auth-service
npm install
npm run dev
```

Abre **http://localhost:4001/demo/** y entra con `ana@example.com` / `wallet-demo-2027`.
Después del login te ofrecerá crear una passkey. Prueba pagar 500 MXN (pasa), luego 15,000 MXN
(pide passkey), reautentícate con la passkey y vuelve a pagar (pasa con `urn:fintech:loa:2`).

## Cómo explicarlo en una entrevista

**"¿Cuál es la diferencia entre autenticación y autorización?"**
Autenticación es probar quién eres (contraseña, passkey). Autorización es decidir qué puedes hacer
(scopes, roles, si la billetera es tuya). Aquí el servidor de auth autentica y emite tokens; la API de
billetera solo autoriza con lo que dice el token firmado.

**"¿Qué es PKCE y por qué es obligatorio?"**
La app web no puede guardar un secreto. Con PKCE la app genera un `code_verifier` aleatorio y manda su hash
(`code_challenge`) al iniciar. Al canjear el código debe mandar el verifier original, así que alguien que
intercepte el código no puede usarlo. Hay una prueba que intenta canjear con otro verifier y falla.

**"¿OAuth y OpenID Connect son lo mismo?"**
OAuth 2.0 es para **autorización** delegada (access tokens para llamar APIs). OpenID Connect agrega
**identidad** encima: el ID token dice quién inició sesión y cómo (`acr`, `amr`).

**"¿Por qué JWT y no tokens opacos?"**
La API valida el JWT localmente con la llave pública (JWKS), sin llamar al servidor en cada petición: menos
latencia y sigue funcionando si el servidor de auth tiene una falla breve. El costo: no se pueden revocar al
instante, por eso duran solo 10 minutos y las sesiones largas usan refresh tokens con rotación.

**"¿Cómo evitas que usen un ID token contra tu API?"**
Exijo `typ: at+jwt` y `aud` de la API. El ID token tiene otro tipo y otra audiencia, así que se rechaza.

**"¿Qué pasa si roban un refresh token?"**
Cada uso devuelve uno nuevo e invalida el anterior. Si alguien presenta uno ya usado, el servidor asume robo
y revoca toda la sesión (la del atacante y la del usuario).

**"¿Por qué passkeys?"**
Están ligadas al dominio, así que un sitio falso no puede usarlas (phishing), y la llave privada nunca sale
del dispositivo. Las ofrezco después del login con contraseña y las exijo solo para pagos grandes
(step-up), para no espantar usuarios.

**"¿Cómo guardas contraseñas?"**
Con scrypt (función lenta y que usa mucha memoria) y sal aleatoria por usuario. Si el correo no existe igual
calculo un hash falso para que el tiempo de respuesta no revele qué correos están registrados.

## Decisiones de diseño (ADRs)

- [0001 — Usar una librería OIDC certificada](docs/adr/0001-certified-oidc-library.md)
- [0002 — Access tokens JWT](docs/adr/0002-jwt-access-tokens.md)
- [0003 — Passkeys y step-up](docs/adr/0003-passkeys-and-step-up.md)
- [0004 — Rotación de refresh tokens](docs/adr/0004-refresh-token-rotation.md)

## La serie Fintech Backend

| # | Habilidad | Repo |
|---|---|---|
| 1 | Diseño de APIs | [fintech-ledger-api](https://github.com/Alfredo2510/fintech-ledger-api) |
| 2 | Autenticación y autorización | **fintech-auth-service** (este) |
| 3 | Bases de datos | [fintech-transactions-db](https://github.com/Alfredo2510/fintech-transactions-db) |
| 4–11 | Caching, eventos, concurrencia, sistemas distribuidos, seguridad, observabilidad, cloud, IA | próximamente |

## Licencia

MIT
