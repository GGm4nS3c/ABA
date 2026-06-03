# Control De Cambios Local

Esta carpeta es la bitacora operativa del scanner. Existe para que una persona o IA pueda retomar trabajo despues de una caida, freeze o cambio grande sin depender del historial del chat.

## Archivos

- `CURRENT_STATUS.md`: estado vivo del proyecto y ultimo punto seguro.
- `CHANGELOG_LOCAL.md`: resumen cronologico de cambios locales.
- `active/`: planes grandes en curso.
- `completed/`: planes grandes cerrados.
- `templates/large-change-plan.md`: plantilla obligatoria para cambios grandes.

## Regla

Antes de modificar el repo en una sesion nueva:

1. Leer `AGENTS.md`.
2. Leer `docs/change-control/CURRENT_STATUS.md`.
3. Revisar planes en `docs/change-control/active/`.
4. Ejecutar `git status --short --branch`.
5. Confirmar si el trabajo pertenece a un plan activo.

## Cambios Grandes

Crear o actualizar un plan en `active/` antes de implementar:

- migraciones Docker o runtime.
- cambios de pipeline o contratos.
- filtros globales de observables.
- reglas de analisis determinista.
- redisenos de UI.
- refactors que toquen varios subsistemas.

Al finalizar, actualizar checklist y validaciones, mover el archivo a `completed/` y hacer commit local.
