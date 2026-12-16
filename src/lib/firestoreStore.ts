import {
  collection,
  deleteDoc,
  doc,
  getDoc,
  getDocs,
  limit,
  query,
  serverTimestamp,
  setDoc,
  updateDoc,
  where,
  writeBatch,
} from 'firebase/firestore';
import type { User } from 'firebase/auth';
import { db, handleFirestoreError, OperationType } from './firebase';
import type {
  FlowLogRecord,
  IncidentRecord,
  IncidentStatus,
  SavedReportRecord,
  SourceType,
  WorkspaceRecord,
} from '../types/security';

function sanitizeId(raw: string): string {
  const cleaned = raw.replace(/[^a-zA-Z0-9_-]/g, '_').slice(0, 120);
  return cleaned.length > 0 ? cleaned : `id_${Date.now()}`;
}

export async function syncUserProfile(user: User): Promise<void> {
  const path = `users/${user.uid}`;
  try {
    const ref = doc(db, 'users', user.uid);
    const snap = await getDoc(ref);
    const displayName = (user.displayName || user.email || 'Security Analyst').slice(0, 120);
    const email = (user.email || 'analyst@example.com').slice(0, 254);

    if (!snap.exists()) {
      await setDoc(ref, {
        uid: user.uid,
        displayName,
        email,
        createdAt: serverTimestamp(),
        updatedAt: serverTimestamp(),
      });
    } else {
      await updateDoc(ref, {
        displayName,
        email,
        updatedAt: serverTimestamp(),
      });
    }
  } catch (error) {
    handleFirestoreError(error, OperationType.WRITE, path);
  }
}

export async function listWorkspaces(uid: string): Promise<WorkspaceRecord[]> {
  const path = 'workspaces';
  try {
    const q = query(
      collection(db, 'workspaces'),
      where('ownerId', '==', uid),
      limit(50),
    );
    const snap = await getDocs(q);
    return snap.docs.map((d) => ({
      id: d.id,
      ...(d.data() as Omit<WorkspaceRecord, 'id'>),
    }));
  } catch (error) {
    handleFirestoreError(error, OperationType.LIST, path);
  }
}

export async function loadWorkspaceDetails(
  uid: string,
  workspaceId: string,
): Promise<{
  flows: FlowLogRecord[];
  incidents: IncidentRecord[];
  reports: SavedReportRecord[];
}> {
  const flowsPath = `workspaces/${workspaceId}/flowLogs`;
  const incidentsPath = `workspaces/${workspaceId}/incidents`;
  const reportsPath = `workspaces/${workspaceId}/savedReports`;

  let flows: FlowLogRecord[] = [];
  let incidents: IncidentRecord[] = [];
  let reports: SavedReportRecord[] = [];

  try {
    const fq = query(
      collection(db, 'workspaces', workspaceId, 'flowLogs'),
      where('ownerId', '==', uid),
      limit(250),
    );
    const fSnap = await getDocs(fq);
    flows = fSnap.docs.map((d) => ({
      id: d.id,
      ...(d.data() as Omit<FlowLogRecord, 'id'>),
    }));
  } catch (error) {
    handleFirestoreError(error, OperationType.LIST, flowsPath);
  }

  try {
    const iq = query(
      collection(db, 'workspaces', workspaceId, 'incidents'),
      where('ownerId', '==', uid),
      limit(100),
    );
    const iSnap = await getDocs(iq);
    incidents = iSnap.docs.map((d) => ({
      id: d.id,
      ...(d.data() as Omit<IncidentRecord, 'id'>),
    }));
  } catch (error) {
    handleFirestoreError(error, OperationType.LIST, incidentsPath);
  }

  try {
    const rq = query(
      collection(db, 'workspaces', workspaceId, 'savedReports'),
      where('ownerId', '==', uid),
      limit(50),
    );
    const rSnap = await getDocs(rq);
    reports = rSnap.docs.map((d) => ({
      id: d.id,
      ...(d.data() as Omit<SavedReportRecord, 'id'>),
    }));
  } catch (error) {
    handleFirestoreError(error, OperationType.LIST, reportsPath);
  }

  return { flows, incidents, reports };
}

export async function createWorkspaceWithCapture(params: {
  uid: string;
  name: string;
  sourceType: SourceType;
  flows: FlowLogRecord[];
  incidents: IncidentRecord[];
  stats: {
    totalFlows: number;
    suspiciousCount: number;
    criticalCount: number;
    totalBytes: number;
  };
}): Promise<WorkspaceRecord> {
  const workspaceId = sanitizeId(`ws_${Date.now()}_${Math.random().toString(36).slice(2, 7)}`);
  const wsPath = `workspaces/${workspaceId}`;

  try {
    const batch = writeBatch(db);
    const wsRef = doc(db, 'workspaces', workspaceId);
    const safeName = params.name.trim().slice(0, 140) || 'Captured Flow Session';

    batch.set(wsRef, {
      ownerId: params.uid,
      name: safeName,
      sourceType: params.sourceType,
      totalFlows: params.stats.totalFlows,
      suspiciousCount: params.stats.suspiciousCount,
      criticalCount: params.stats.criticalCount,
      totalBytes: params.stats.totalBytes,
      createdAt: serverTimestamp(),
      updatedAt: serverTimestamp(),
    });

    // Cap batch subcollection writes safely within Firestore 500-op limit
    const cappedFlows = params.flows.slice(0, 350);
    for (const f of cappedFlows) {
      const flowId = sanitizeId(f.id);
      const flowRef = doc(db, 'workspaces', workspaceId, 'flowLogs', flowId);
      batch.set(flowRef, {
        ownerId: params.uid,
        workspaceId,
        timestamp: f.timestamp.slice(0, 64),
        srcIp: f.srcIp.slice(0, 64),
        srcPort: Math.max(0, Math.min(65535, Math.trunc(f.srcPort))),
        dstIp: f.dstIp.slice(0, 64),
        dstPort: Math.max(0, Math.min(65535, Math.trunc(f.dstPort))),
        protocol: f.protocol.slice(0, 24),
        bytes: Math.max(0, Math.trunc(f.bytes)),
        packets: Math.max(0, Math.trunc(f.packets)),
        flags: f.flags.slice(0, 32),
        payloadSnippet: f.payloadSnippet.slice(0, 512),
        severity: f.severity,
        threatType: f.threatType.slice(0, 120),
        ruleMatched: f.ruleMatched.slice(0, 120),
        createdAt: serverTimestamp(),
      });
    }

    const cappedIncidents = params.incidents.slice(0, 100);
    for (const inc of cappedIncidents) {
      const incId = sanitizeId(inc.id);
      const incRef = doc(db, 'workspaces', workspaceId, 'incidents', incId);
      batch.set(incRef, {
        ownerId: params.uid,
        workspaceId,
        srcIp: inc.srcIp.slice(0, 64),
        threatCategory: inc.threatCategory.slice(0, 120),
        severity: inc.severity,
        flowCount: Math.max(1, Math.trunc(inc.flowCount)),
        totalBytes: Math.max(0, Math.trunc(inc.totalBytes)),
        targetPorts: inc.targetPorts.slice(0, 16).map((p) => Math.max(0, Math.min(65535, Math.trunc(p)))),
        firstSeen: inc.firstSeen.slice(0, 64),
        lastSeen: inc.lastSeen.slice(0, 64),
        status: inc.status,
        summary: inc.summary.slice(0, 500),
        createdAt: serverTimestamp(),
        updatedAt: serverTimestamp(),
      });
    }

    await batch.commit();

    return {
      id: workspaceId,
      ownerId: params.uid,
      name: safeName,
      sourceType: params.sourceType,
      totalFlows: params.stats.totalFlows,
      suspiciousCount: params.stats.suspiciousCount,
      criticalCount: params.stats.criticalCount,
      totalBytes: params.stats.totalBytes,
    };
  } catch (error) {
    handleFirestoreError(error, OperationType.WRITE, wsPath);
  }
}

export async function updateIncidentStatus(
  workspaceId: string,
  incidentId: string,
  status: IncidentStatus,
): Promise<void> {
  const path = `workspaces/${workspaceId}/incidents/${incidentId}`;
  try {
    const ref = doc(db, 'workspaces', workspaceId, 'incidents', incidentId);
    await updateDoc(ref, {
      status,
      updatedAt: serverTimestamp(),
    });
  } catch (error) {
    handleFirestoreError(error, OperationType.UPDATE, path);
  }
}

export async function saveSqlReport(params: {
  uid: string;
  workspaceId: string;
  title: string;
  description: string;
  sqlQuery: string;
}): Promise<SavedReportRecord> {
  const reportId = sanitizeId(`rep_${Date.now()}_${Math.random().toString(36).slice(2, 6)}`);
  const path = `workspaces/${params.workspaceId}/savedReports/${reportId}`;
  try {
    const ref = doc(db, 'workspaces', params.workspaceId, 'savedReports', reportId);
    const payload = {
      ownerId: params.uid,
      workspaceId: params.workspaceId,
      title: params.title.trim().slice(0, 120) || 'Custom SQL Report',
      description: params.description.trim().slice(0, 300),
      sqlQuery: params.sqlQuery.trim().slice(0, 4000),
      createdAt: serverTimestamp(),
    };
    await setDoc(ref, payload);
    return {
      id: reportId,
      ownerId: payload.ownerId,
      workspaceId: payload.workspaceId,
      title: payload.title,
      description: payload.description,
      sqlQuery: payload.sqlQuery,
    };
  } catch (error) {
    handleFirestoreError(error, OperationType.CREATE, path);
  }
}

export async function deleteSavedSqlReport(workspaceId: string, reportId: string): Promise<void> {
  const path = `workspaces/${workspaceId}/savedReports/${reportId}`;
  try {
    await deleteDoc(doc(db, 'workspaces', workspaceId, 'savedReports', reportId));
  } catch (error) {
    handleFirestoreError(error, OperationType.DELETE, path);
  }
}

export async function deleteWorkspace(workspaceId: string): Promise<void> {
  const path = `workspaces/${workspaceId}`;
  try {
    await deleteDoc(doc(db, 'workspaces', workspaceId));
  } catch (error) {
    handleFirestoreError(error, OperationType.DELETE, path);
  }
}
