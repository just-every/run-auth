import {all,one,run,random,AuthError} from '../core.mjs';
import {roleState,roleStateFor} from '../roles/state.mjs';
import {mfaRows} from './mfa.mjs';
import {PASSKEY_FACTS} from './reports.mjs';
import {reportDownloadPath} from './scheduled-routes.mjs';
import {WEEK,activeAdministrator,epochIs,verifiedAddress,exportGroup,exportReportRows,disableSchedule} from './schedules.mjs';

async function administratorState(ctx,personId) {
 if (!await one(ctx,activeAdministrator,personId)) return null;
 try {
  const state=await roleState(ctx,{person_id:personId});
  return state.legacy ? state : null;
 } catch (error) {
  if (error instanceof AuthError && error.message==='session_authority_changed') return null;
  throw error;
 }
}

async function captureRun(ctx,schedule) {
 const state=await administratorState(ctx,schedule.person_id);
 if (!state) return disableSchedule(ctx,schedule.id);
 const people=[...state.dir.people.values()].filter(person=>state.memberships.get(person.id).has(schedule.group_id));
 const keys=await all(ctx,PASSKEY_FACTS);
 const rows=mfaRows(state,people,keys);
 const id=random(),now=ctx.now(),nextAt=schedule.next_at+(Math.floor((now-schedule.next_at)/WEEK)+1)*WEEK;
 const p=(sql,...args)=>ctx.db.prepare(sql).bind(...args);
 const won='EXISTS(SELECT 1 FROM auth_mfa_report_runs WHERE id=?)';
 const snapshots=[];
 for (let offset=0;offset<rows.length;offset+=100) {
  snapshots.push(p(`INSERT INTO auth_mfa_report_rows(run_id,person_id,snapshot)
   SELECT ?,json_extract(value,'$.personId'),value FROM json_each(?) WHERE ${won}`,
   id,JSON.stringify(rows.slice(offset,offset+100)),id));
 }
 // One transaction owns the weekly slot, the complete roster and the pending
 // notices. A missed interval coalesces into one capture and keeps its UTC cadence.
 await ctx.db.batch([
  p(`INSERT INTO auth_mfa_report_runs(id,schedule_id,due_at,captured_at,expires_at,row_count)
    SELECT ?,id,next_at,?,?,? FROM auth_mfa_report_schedules WHERE id=? AND disabled_at IS NULL AND next_at=?
    AND EXISTS(${activeAdministrator}) AND ${epochIs}`,
   id,now,now+WEEK,rows.length,schedule.id,schedule.next_at,schedule.person_id,state.epoch),
  ...snapshots,
  p(`INSERT INTO auth_mfa_report_deliveries(run_id,person_id,state)
   SELECT ?,person_id,'pending' FROM auth_mfa_report_recipients WHERE schedule_id=? AND ${won}`,id,schedule.id,id),
  p(`UPDATE auth_mfa_report_schedules SET next_at=? WHERE id=? AND ${won}`,nextAt,schedule.id,id),
 ]);
}

async function deliverRun(ctx,report) {
 const state=await administratorState(ctx,report.creator_id);
 if (!state) return disableSchedule(ctx,report.schedule_id);
 const identity=await one(ctx,verifiedAddress+' AND p.id=? AND p.email=?',report.person_id,report.email);
 const recipient=identity && state.dir.people.get(report.person_id)?.status==='active' && roleStateFor(ctx,state,report.person_id);
 const allowed=recipient && exportGroup(recipient,report.group_id) && exportReportRows(recipient,
  await all(ctx,'SELECT person_id FROM auth_mfa_report_rows WHERE run_id=?',report.run_id));
 // Claim before crossing the mail boundary. An interrupted provider attempt
 // may already have sent its email, so only a still-pending notice is resumed.
 const liveRecipient=`EXISTS(${verifiedAddress} AND p.id=? AND p.email=?)`;
 const claimed=await run(ctx,`UPDATE auth_mfa_report_deliveries SET state=?
  WHERE run_id=? AND person_id=? AND state='pending' AND ${epochIs} AND EXISTS(${activeAdministrator})
  AND EXISTS(SELECT 1 FROM auth_mfa_report_runs r JOIN auth_mfa_report_schedules s ON s.id=r.schedule_id
   WHERE r.id=? AND r.expires_at>? AND s.disabled_at IS NULL
   AND (SELECT COUNT(*) FROM auth_mfa_report_rows WHERE run_id=r.id)=r.row_count)
  AND (?=0 OR ${liveRecipient})`,
  allowed?'dispatching':'refused',report.run_id,report.person_id,state.epoch,report.creator_id,
  report.run_id,ctx.now(),allowed?1:0,report.person_id,report.email);
 if (!allowed || !claimed.meta.changes) return;
 const link=ctx.origin+(ctx.basePath??'')+reportDownloadPath(report.run_id);
 let outcome='failed';
 try {
  await ctx.mail({personId:report.person_id,to:report.email,subject:'Weekly MFA enrollment report',
   text:`Sign in with your Auth passkey and confirm your email to download the CSV. The link expires after seven days.\n\n${link}`,
   html:`<p>Sign in with your Auth passkey and confirm your email to download the CSV. The link expires after seven days.</p><p><a href="${link}">Download the MFA enrollment report</a></p>`});
  outcome='sent';
 } catch {
  // The existing delivery journal records the transport outcome.
 }
 await run(ctx,"UPDATE auth_mfa_report_deliveries SET state=? WHERE run_id=? AND person_id=? AND state='dispatching'",
  outcome,report.run_id,report.person_id);
}

export async function maintainMfaReports(ctx) {
 const now=ctx.now();
 // Erasure can remove an individual snapshot row. Never deliver or export a
 // partially erased capture.
 await run(ctx,`DELETE FROM auth_mfa_report_runs WHERE expires_at<=? OR
  (SELECT COUNT(*) FROM auth_mfa_report_rows WHERE run_id=auth_mfa_report_runs.id)<>row_count`,now);
 for (const schedule of await all(ctx,`SELECT * FROM auth_mfa_report_schedules
  WHERE disabled_at IS NULL AND next_at<=? ORDER BY next_at,id LIMIT 10`,now)) await captureRun(ctx,schedule);
 if (!ctx.mail) return;
 const pending=await all(ctx,`SELECT d.run_id,d.person_id,t.email,r.schedule_id,s.person_id AS creator_id,s.group_id
  FROM auth_mfa_report_deliveries d JOIN auth_mfa_report_runs r ON r.id=d.run_id
  JOIN auth_mfa_report_schedules s ON s.id=r.schedule_id
  JOIN auth_mfa_report_recipients t ON t.schedule_id=s.id AND t.person_id=d.person_id
  WHERE d.state='pending' AND s.disabled_at IS NULL AND r.expires_at>?
  ORDER BY r.captured_at,d.run_id,d.person_id LIMIT 25`,now);
 for (const report of pending) await deliverRun(ctx,report);
}
