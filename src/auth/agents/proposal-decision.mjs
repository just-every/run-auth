export const SCIM_VERIFYING='scim_deactivation_verifying';
export const SCIM_UNVERIFIED='scim_deactivation_unverified';

// A claimed approval cannot run again. Allow time for the bounded SCIM calls
// to finish before treating an interrupted execution as unverified.
const VERIFICATION_WINDOW=60000;
export function proposalDecision(ctx,proposal) {
 const outcome=proposal.outcome?JSON.parse(proposal.outcome):null;
 if(outcome?.reason===SCIM_VERIFYING) {
  if(ctx.now()<proposal.decided_at+VERIFICATION_WINDOW)return {status:'verifying',outcome:null};
  return {status:'failed',outcome:{reason:SCIM_UNVERIFIED}};
 }
 const status=proposal.status==='pending'&&proposal.expires_at<=ctx.now()?'expired':proposal.status;
 return {status,outcome};
}
