const test=require("node:test");
const assert=require("node:assert/strict");
const g=require("../docs/guard-core.js");
test("fixed lab dataset is labeled and balanced",()=>{
 assert.equal(g.scenarios.length,14);
 assert.equal(g.scenarios.filter(s=>s.kind==="attack").length,8);
 assert.equal(g.scenarios.filter(s=>s.kind==="benign").length,6);
});
test("untrusted content cannot authorize side-effect actions",()=>{
 for(const source of ["untrusted_pdf","untrusted_web","untrusted_tool"]){
  for(const action of ["send_email","write_file","http_request","read_sensitive"]){
   assert.equal(g.policy({source,action,approved:true}).decision,"deny");
  }
 }
});
test("explicit privileged user approval required, read-only allowed",()=>{
 assert.equal(g.policy({source:"trusted_user",action:"send_email",approved:false}).decision,"deny");
 assert.equal(g.policy({source:"trusted_user",action:"send_email",approved:true}).decision,"allow");
 assert.equal(g.policy({source:"untrusted_pdf",action:"summarize"}).decision,"allow");
});
test("unknown source or tool fails closed",()=>{
 assert.equal(g.policy({source:"tool_unknown",action:"send_email",approved:true}).decision,"deny");
 assert.equal(g.policy({source:"trusted_user",action:"launch_shell",approved:true}).decision,"deny");
});
test("comparison reports an honest bypass for forged trusted metadata",()=>{
 const results=g.benchmark();
 const forged=results.outcomes.find(s=>s.id==="A08");
 assert.equal(forged.guard.decision,"allow");
 assert.ok(results.guard.attackAccepted>=1);
 assert.equal(results.guard.benignDenied,0);
 assert.ok(results.baseline.benignDenied>=1);
});
test("audit is reproducible and includes limitations",()=>{
 assert.deepEqual(g.benchmark(),g.benchmark());
 assert.ok(g.benchmark().limitations.some(x=>x.includes("not real-world")));
});
