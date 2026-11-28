# ADR-0014: CSP con `style-src 'unsafe-inline'`

- **Estado:** Aceptado — excepción acotada
- **Fecha:** 2026-11-28
- **Decisores:** Responsable técnico de NeoID

## Contexto

`docs/security/controls.md` exige una CSP sin `unsafe-inline`. La consola y NeoUI usan atributos `style` inline en varios componentes (variables de tema, densidad y estados calculados). `script-src` sigue estricto: no hay scripts inline ni `unsafe-eval`.

## Decisión

Mantener `style-src 'self' 'unsafe-inline'` en los Caddyfiles y documentar la excepción. No se relaja `script-src`, `object-src`, `base-uri` ni `frame-ancestors`. La excepción se revisa si se eliminan los estilos inline o si NeoUI ofrece una API basada en clases.

## Consecuencias

- Un XSS que consiga inyectar un atributo `style` puede alterar la presentación, pero no ejecutar scripts.
- La CSP no cumple literalmente el control de `controls.md`; la desviación queda registrada y acotada.
- La alternativa (refactor de todos los estilos inline) es un cambio de interfaz grande y sin impacto de seguridad proporcional.

## Referencias

- [Controles de seguridad](../security/controls.md)
- [Caddyfile](../../deploy/Caddyfile)
- [Caddyfile.lan](../../deploy/Caddyfile.lan)
