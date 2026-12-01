import {readFileSync} from 'node:fs';

const [command,...counts]=process.argv.slice(2);

if(command==='count') {
 const results=readFileSync(0,'utf8');
 // Node's TAP summary includes child tests. Go's verbose runner names each test as it starts.
 const nodeCounts=[...results.matchAll(/^# tests (\d+)$/gm)].map(([,count])=>Number(count));
 const goCount=[...results.matchAll(/^=== RUN +\S+/gm)].length;
 if(!nodeCounts.length)throw new Error('Missing Node test totals');
 console.log(nodeCounts.reduce((sum,count)=>sum+count,goCount));
} else if(command==='check') {
 if(!counts.length||counts.some(count=>!/^\d+$/.test(count)||Number(count)<1))throw new Error('Missing or invalid Verify shard test total');
 const total=counts.reduce((sum,count)=>sum+Number(count),0);
 const {count,cap}=JSON.parse(readFileSync(new URL('../test-budget.json',import.meta.url),'utf8'));
 console.log(`Auth tests: ${total} (recorded ${count}, cap ${cap})`);
 if(total>cap)throw new Error('Auth test budget exceeded');
 if(total!==count)throw new Error('Update the test count in test-budget.json');
} else {
 throw new Error('Expected count or check');
}
