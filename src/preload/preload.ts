/**
 * Preload — die EINZIGE Brücke zwischen Renderer und Main (der
 * Renderer bekommt NIE direkten Node-/fs-/ipcRenderer-Zugriff).
 *
 * Über contextBridge wird eine minimale, typisierte async-API freigegeben.
 * Jede Methode ruft ausschließlich `ipcRenderer.invoke(<kanal>, args)` auf —
 * kein weiterer Node-/Prozess-Zugriff verlässt diese Datei. Läuft in einem
 * gesandboxten Preload (sandbox:true) und ist daher CommonJS.
 */

import { contextBridge, ipcRenderer, type IpcRendererEvent } from 'electron';

import { AGENT_IPC, AGENT_LIVE, BRIDGE_KEY, IPC, LIVE, SETUP_IPC } from '../shared/channels.js';
import type { AuditWallApi } from '../shared/channels.js';
import type { RunningSessionsSnapshot, SessionsSnapshot } from '../shared/types.js';

const api: AuditWallApi = {
  listSessions: (workspace) => ipcRenderer.invoke(IPC.listSessions, { workspace }),
  getSession: (ref) => ipcRenderer.invoke(IPC.getSession, { ref }),
  getEvents: (ref) => ipcRenderer.invoke(IPC.getEvents, { ref }),
  verifySession: (ref) => ipcRenderer.invoke(IPC.verifySession, { ref }),
  getBelegInfo: () => ipcRenderer.invoke(IPC.getBelegInfo, {}),
  getWorkspaces: () => ipcRenderer.invoke(IPC.getWorkspaces, {}),
  getPolicy: () => ipcRenderer.invoke(IPC.getPolicy, {}),
  getReadiness: (workspace) => ipcRenderer.invoke(IPC.getReadiness, { workspace }),
  getSelftestInfo: () => ipcRenderer.invoke(IPC.getSelftestInfo, {}),
  getDiffIndex: (ref) => ipcRenderer.invoke(IPC.getDiffIndex, { ref }),
  getDiff: (ref, diffId) => ipcRenderer.invoke(IPC.getDiff, { ref, diffId }),
  runSelftest: () => ipcRenderer.invoke(IPC.runSelftest, {}),
  savePolicy: (config) => ipcRenderer.invoke(IPC.savePolicy, { config }),
  runExport: (request) => ipcRenderer.invoke(IPC.runExport, request),
  subscribeSessions: (handler) => {
    // Nur die redigierte Nutzlast an den Renderer reichen — niemals das
    // IpcRendererEvent (das trägt Prozess-/Sender-Interna).
    const listener = (_event: IpcRendererEvent, payload: SessionsSnapshot): void =>
      handler(payload);
    ipcRenderer.on(LIVE.pushSessions, listener);
    ipcRenderer.send(LIVE.subscribeSessions);
    return () => {
      ipcRenderer.removeListener(LIVE.pushSessions, listener);
      ipcRenderer.send(LIVE.unsubscribeSessions);
    };
  },

  // Setup-Wizard (privilegierte Setup-IPC). Es werden AUSSCHLIESSLICH die
  // validierten, serialisierbaren Argumente übergeben — nie ein Pfad/Kommando.
  getSetupStatus: () => ipcRenderer.invoke(SETUP_IPC.getSetupStatus, {}),
  setAdapterEnabled: (input) => ipcRenderer.invoke(SETUP_IPC.setAdapterEnabled, input),
  runSetupSelftest: () => ipcRenderer.invoke(SETUP_IPC.runSelftest, {}),
  setRedactionMode: (input) => ipcRenderer.invoke(SETUP_IPC.setRedactionMode, input),

  // OS-Prozess-Erkennung + Projekt-Aufzeichnung + Log-Ordner (privilegierte
  // Agent-IPC). Nur validierte, serialisierbare Argumente — nie ein Kommando.
  getRunningAgentSessions: () => ipcRenderer.invoke(AGENT_IPC.getRunningAgentSessions, {}),
  getRecordableProjects: () => ipcRenderer.invoke(AGENT_IPC.getRecordableProjects, {}),
  setProjectRecording: (input) => ipcRenderer.invoke(AGENT_IPC.setProjectRecording, input),
  openSessionLogFolder: (sessionRef) =>
    ipcRenderer.invoke(AGENT_IPC.openSessionLogFolder, { sessionRef }),
  getAppSettings: () => ipcRenderer.invoke(AGENT_IPC.getAppSettings, {}),
  setAutoOpenLogFolder: (enabled) =>
    ipcRenderer.invoke(AGENT_IPC.setAutoOpenLogFolder, { enabled }),
  subscribeRunningSessions: (handler) => {
    const listener = (_event: IpcRendererEvent, payload: RunningSessionsSnapshot): void =>
      handler(payload);
    ipcRenderer.on(AGENT_LIVE.pushRunning, listener);
    ipcRenderer.send(AGENT_LIVE.subscribeRunning);
    return () => {
      ipcRenderer.removeListener(AGENT_LIVE.pushRunning, listener);
      ipcRenderer.send(AGENT_LIVE.unsubscribeRunning);
    };
  },
  onSessionFinalized: (handler) => {
    const listener = (_event: IpcRendererEvent, sessionRef: string): void => handler(sessionRef);
    ipcRenderer.on(AGENT_LIVE.sessionFinalized, listener);
    return () => {
      ipcRenderer.removeListener(AGENT_LIVE.sessionFinalized, listener);
    };
  },
};

contextBridge.exposeInMainWorld(BRIDGE_KEY, api);
