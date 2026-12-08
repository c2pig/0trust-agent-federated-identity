import { startLabServer } from '@c2pig/lab-runtime';
import { createCloudRunApp } from './app.ts';

startLabServer(() => createCloudRunApp(), { labName: 'agent-federated-identity' });
