import React, { useCallback, useEffect, useState } from 'react';
import { Layout } from './components/Layout';
import { RevealGateModal, type RevealPayload } from './components/RevealGateModal';
import { ApproveTxModal, type StagedConfirmation } from './components/ApproveTxModal';
import { BotDrawers } from './components/BotDrawers';
import { ConsolePage } from './pages/ConsolePage';
import { WorkflowPage } from './pages/WorkflowPage';
import { BatchPage } from './pages/BatchPage';
import { AtlasPage } from './pages/AtlasPage';
import { PortfolioPage } from './pages/PortfolioPage';
import { CanaryPage } from './pages/CanaryPage';
import { LogPage } from './pages/LogPage';
import { WizardPage } from './pages/WizardPage';

interface ActiveTxStage {
  staged: StagedConfirmation;
  onExecute: (simulateOnly: boolean) => Promise<{ ok: boolean; error?: string }>;
}

export default function App() {
  const [currentPath, setCurrentPath] = useState<string>(() =>
    typeof window !== 'undefined' ? (window.location.pathname || '/') + (window.location.search || '') : '/',
  );
  const [revealPayload, setRevealPayload] = useState<RevealPayload | null>(null);
  const [activeTx, setActiveTx] = useState<ActiveTxStage | null>(null);
  const [txBusy, setTxBusy] = useState(false);

  useEffect(() => {
    const onPop = () => setCurrentPath((window.location.pathname || '/') + (window.location.search || ''));
    window.addEventListener('popstate', onPop);
    return () => window.removeEventListener('popstate', onPop);
  }, []);

  const navigate = useCallback((path: string) => {
    if (typeof window !== 'undefined') {
      const currentFull = (window.location.pathname || '/') + (window.location.search || '');
      if (currentFull !== path) {
        window.history.pushState({}, '', path);
        setCurrentPath(path);
        window.scrollTo({ top: 0, behavior: 'smooth' });
      }
    }
  }, []);

  const handleStageTx = useCallback(
    (staged: StagedConfirmation, onExecute: (simulateOnly: boolean) => Promise<{ ok: boolean; error?: string }>) => {
      setActiveTx({ staged, onExecute });
    },
    [],
  );

  const handleTxRun = async (simulateOnly: boolean) => {
    if (!activeTx) return;
    setTxBusy(true);
    try {
      const result = await activeTx.onExecute(simulateOnly);
      if (result.ok) {
        setActiveTx(null);
      } else {
        setActiveTx((prev) =>
          prev
            ? {
                ...prev,
                staged: {
                  ...prev.staged,
                  error: result.error || 'Transaction verification or broadcast failed.',
                },
              }
            : null,
        );
      }
    } catch (err) {
      setActiveTx((prev) =>
        prev
          ? {
              ...prev,
              staged: {
                ...prev.staged,
                error: err instanceof Error ? err.message : 'Unexpected broadcast error',
              },
            }
          : null,
      );
    } finally {
      setTxBusy(false);
    }
  };

  const handleSelfHeal = (patch: Record<string, string | number>) => {
    setActiveTx((prev) => {
      if (!prev) return null;
      const updatedDetails = prev.staged.details.map((d) => {
        if (d.label === 'Fee' && patch.fee !== undefined) {
          return { ...d, value: `${patch.fee} stroops (patched)` };
        }
        if (d.label === 'Sequence' && patch.sequence !== undefined) {
          return { ...d, value: String(patch.sequence) };
        }
        return d;
      });
      return {
        ...prev,
        staged: {
          ...prev.staged,
          error: null,
          fields: { ...(prev.staged.fields || {}), ...patch },
          details: updatedDetails,
        },
      };
    });
  };

  const routePath = currentPath.split('?')[0] || '/';

  const renderPage = () => {
    if (routePath === '/wizard' || routePath.startsWith('/wizard/')) {
      return <WizardPage onStageTx={handleStageTx} onNavigate={navigate} />;
    }
    if (routePath === '/workflow' || routePath.startsWith('/workflow/')) {
      return <WorkflowPage onReveal={setRevealPayload} onStageTx={handleStageTx} />;
    }
    if (routePath === '/batch' || routePath.startsWith('/batch/')) {
      return <BatchPage onReveal={setRevealPayload} onNavigate={navigate} />;
    }
    if (routePath === '/atlas' || routePath.startsWith('/atlas/')) {
      return <AtlasPage onNavigate={navigate} />;
    }
    if (routePath === '/portfolio') {
      return <PortfolioPage onReveal={setRevealPayload} onStageTx={handleStageTx} onNavigate={navigate} />;
    }
    if (routePath.startsWith('/portfolio/')) {
      const fileId = routePath.slice('/portfolio/'.length).split('/')[0];
      return (
        <PortfolioPage
          fileId={fileId}
          onReveal={setRevealPayload}
          onStageTx={handleStageTx}
          onNavigate={navigate}
        />
      );
    }
    if (routePath === '/canary' || routePath.startsWith('/canary/')) {
      return <CanaryPage />;
    }
    if (routePath === '/log' || routePath.startsWith('/log/')) {
      return <LogPage />;
    }
    return <ConsolePage onReveal={setRevealPayload} onStageTx={handleStageTx} onNavigate={navigate} />;
  };

  return (
    <>
      <Layout currentPath={currentPath} onNavigate={navigate}>
        {renderPage()}
      </Layout>

      <BotDrawers currentPath={currentPath} onNavigate={navigate} />

      <RevealGateModal payload={revealPayload} onClose={() => setRevealPayload(null)} />

      <ApproveTxModal
        staged={activeTx?.staged || null}
        busy={txBusy}
        onApprove={() => handleTxRun(false)}
        onSimulate={() => handleTxRun(true)}
        onDeny={() => setActiveTx(null)}
        onSelfHeal={handleSelfHeal}
      />
    </>
  );
}
