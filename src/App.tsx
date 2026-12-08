import React from 'react';
import { LabLeaseGuard } from '@c2pig/lab-shell';
import { AfiPage } from './pages/AfiPage.tsx';

export default function App(): React.ReactElement {
  return (
    <LabLeaseGuard labSlug="agent-federated-identity" labTitle="Agent Federated Identity">
      <AfiPage />
    </LabLeaseGuard>
  );
}
