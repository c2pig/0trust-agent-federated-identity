/**
 * Workbench 5 engine. One module per component, matching docs/ARCHITECTURE.md:
 *   core (state, context, audit emit) · controlPlane (right pane) · broker · gateway · scenarios (left pane) · approval · evidence
 * The handler imports from here only.
 */
export * from './core.ts';
export * from './controlPlane.ts';
export * from './scenarios.ts';
export * from './approval.ts';
export * from './evidence.ts';
