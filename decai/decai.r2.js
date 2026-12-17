📦
27451 /main.js
✄
var re="1.5.4",A="decai",R="~/.config/r2ai",D=R+"/apikeys.txt",N=R+"/decai.txt",K="Rewrite this pseudocode into concise and clean code. Output only the provided function. Do not add wrappers, helper examples, test code, or main-like functions. Replace goto with structured control flow, simplify as much as possible, infer types and use better names for variables and parameters, some strings may be appearing as comments, preserve only what is implied by the input, and remove dead code.",Y={decai:`# Using Decai

Decai is the radare2 plugin for decompiling functions with the help of language models.

By default uses a local ollama server, but can you can pick any other service by using 'decai -e api=?'.

[0x00000000]> decai -e api=?
r2ai deepseek anthropic claude gemini groq hf lmstudio mistral ollama ollamacloud openapi openai openrouter vllm xai zen

## Using Ollama

* Visit https://ollama.com to install it.
* Download the model of choice: 'ollama run llama3.3'
* Configure decai to use the given model with: 'decai -e model=?'

These are the most recommended models for decompiling in local:

* hhao/qwen2.5-coder-tools:latest (18GB of ram)
* hhao/qwen2.5-coder-tools:32b (24GB of ram required)

## OpenAI-compatible servers

Use 'api=openapi' (alias 'vllm') to connect without sending OPENAI_API_KEY.

[0x00000000]> decai -e api=openapi
[0x00000000]> decai -e baseurl=http://127.0.0.1:8000/v1
[0x00000000]> decai -e model=?
[0x00000000]> decai -e model=<model ID from the list>

## Common Options
* 'decai -e baseurl=<url>' set the full API root, including /v1 for OpenAI-compatible servers and Anthropic
* 'decai -e apitype=chat|generate' choose the Ollama API endpoint (default: chat)
* 'decai -e headers=Authorization: Bearer ...\\nUser-Agent: curl/8.7.1' add or override HTTP headers
* "export DECAI_HEADERS='Authorization: Bearer ...\\nUser-Agent: curl/8.7.1'" set extra headers from the environment
* 'decai -e http=auto|r2|curl' select the HTTP transport (default: auto)
* 'auto' prefers curl for plain HTTP generation when available outside the sandbox, and r2.http otherwise
* 'decai -e timeout=0' disable curl timeouts, or set a positive number of seconds

* 'decai -e deterministic=true' to remove randomness from decompilation responses
* 'decai -e lang=Python' to output the decompilation in Python instead of C
* 'decai -e hlang=Catalan' to add comments or explanations in that language (instead of English)
* 'decai -e cmds=pdd,pdg' use r2dec and r2ghidra instead of r2's pdc as input for decompiling
* 'decai -e prompt=..' default prompt must be fine for most models and binaries, feel free to tweak it

## API Keys

Remove services like OpenAI, Mistral, Anthropic, Grok, Gemini, .. require API keys to work.

See 'decai -k' to list the status of available APIkeys
Use 'decai -K' to edit apikeys.txt and 'decai -E' to edit decai.txt.

Decai will pick them from the environment or the config files in your home:

* echo KEY > ~/.r2ai.openai-key
* export OPENAI_API_KEY=...
* put one 'key=value' pair per line in ~/.config/r2ai/decai.txt

## Using the R2AI Server:

Install r2ai or r2ai-server with r2pm:

[0x0000000]> decai -e api=r2ai
[0x0000000]> r2pm -ci r2ai

Choose one of the recommended models (after r2pm -r r2ai):

* -m ibm-granite/granite-20b-code-instruct-8k-GGUF
* -m QuantFactory/granite-8b-code-instruct-4k-GGUF
* -m TheBloke/Mistral-7B-Instruct-v0.2-GGUF

Start the webserver:

$ r2pm -r r2ai-server -l r2ai -m granite-8...
`,auto:`# Radare2 Auto Mode

Use function calling to execute radare2 commands in order to resolve the user request defined in the "User Prompt" section, analyze the responses attached in the "Command Results" section.

## Function Calling

Respond ONLY using plain JSON. Process user query and decide which function calls are necessary to solve the task.

1. Analyze the user request to determine if we need to run commands to extend the knowledge and context of the problem.
2. If function call is needed, construct the JSON like this:
 - Fill the "action" key with the "r2cmd" value.
 - Specify the "command" as a string.
 - Optionally, provide a "reason" and "description"
3. If the answer can be provided and no more function calls are required:
 - Use the key "action": "reply".
 - Include "response" with the direct answer to the user query.

Return the result as a JSON object.

### Sample Function Calling Communication

Command Results: already performed actions with their responses
User Prompt: "Count how many functions we have here."
Response:
{
    "action": "r2cmd",
    "command": "aflc",
    "description": "Count functions"
    "reason": "Evaluate if the program is analyzed before running aaa"
}

## Rules

Use radare2 to resolve user requests.

* Explain each step in the "reason" field of the JSON.
* Follow the initial analysis instructions.
* Output only valid JSON as specified.
* Decompile and inspect functions, starting from main.
* Run only the needed commands to gather info.
* Use "@ (address|symbol)" to seek temporarily.
* Output should be a verbose markdown report.
* Use "sym." or "fcn." prefixes if "pdc" is empty.
* If a seek fails, use "f~name" to find the symbol's address.

### Initial Analysis

1. Run "aflc" to count the number of functions
2. If the output of "aflc" is "0" run "aaa" once, then "aflc" again
3. Run only one command at a time (do not use ";")

### Special cases

* On Swift binaries run...
`};var I={decopipe:{use:!1},host:"http://localhost",port:"11434",baseurl:"",extraHeaders:[],api:"ollama",pipeline:"",commands:"pdc",yolo:!1,tts:!1,language:"C",humanLanguage:"English",deterministic:!0,debug:!1,timeout:180,http:"auto",think:"",apitype:"chat",useFiles:!1,contextFile:"",model:"",cache:!1,maxInputTokens:-1,prompt:K,lastOutput:""},o={...I,decopipe:{...I.decopipe},extraHeaders:[...I.extraHeaders]};function se(e){return(r2.cmd("-e dir.tmp").trim()??".")+"/"+e}function ie(e){if(!e.startsWith("~/"))return e;let t=r2.cmd("'%HOME").trim()||r2.cmd("'%USERPROFILE").trim();return t?t+e.slice(1):e}function j(e,t){r2.cmd("'mkdir -p "+ie(e)),r2.cmd("'touch "+ie(t))}function H(e){return(r2.cmd2("test -h").logs?.[0]?.message??"").includes("-fdx")?!0:r2.cmd("'test -vf "+e).startsWith("found")}function z(e,t){return e+" ".repeat(Math.max(0,t-e.length))}function E(e,t){return e.replace(/\/+$/,"")+"/"+t.replace(/^\/+/,"")}function ae(e){return e.replace(/\x1b\[[0-9;]*m/g,"")}function le(e){let t=e.match(/```json\s*([\s\S]*?)```/);return t&&t[1]?t[1].trim():e}function ce(e){let t=e,n=t.indexOf("{");n!==-1&&(t=t.slice(n));let r=t.lastIndexOf("}");return r!==-1&&(t=t.slice(0,r+1)),t}function V(e){return btoa(e)}function ue(e,t){let n=V(t);r2.cmd("p6ds "+n+" > "+e)}function O(e){let t=e;return t=t.replace(/<think>[\s\S]*?<\/think>/gi,""),t.split(`
`).filter(n=>!n.trim().startsWith("```")).join(`
`)}function de(e){o.debug&&console.log(e)}function pe(e){let t={};for(let n of e.split(/\r?\n/)){let r=n.trim();if(!r||r.startsWith("#"))continue;let[i,...s]=r.split("=");if(!i||s.length===0)continue;let a=s.join("=").trim(),l=i.toLowerCase().replace(/_api_key$/i,"");t[l]=a}return t}var Me=["DECAI_HEADERS","R2AI_HEADERS"];function De(e){let t=r2.cmd("'%"+e).trim();return t!==""&&!t.includes("=")?t:""}function Ke(e){return e.trim().toLowerCase()}function je(e){let t=e.indexOf(":"),n=e.indexOf("="),r=t!==-1&&(n===-1||t<n)?t:n;if(r===-1)return null;let i=e.slice(0,r).trim();return i===""?null:{name:i,value:e.slice(r+1).trim()}}function Fe(e){return e.value===""?`${e.name}:`:`${e.name}: ${e.value}`}function fe(e,t){for(let n of e){let r=je(n.trim());r&&t.set(Ke(r.name),Fe(r))}}function Q(e){let t=new Map,n=e.replace(/\\n/g,`
`).split(/\r?\n/g).filter(r=>{let i=r.trim();return i&&!i.startsWith("#")});return fe(n,t),Array.from(t.values())}function me(e){return e.join("\\n")}function C(...e){let t=new Map;for(let n of e)fe(n,t);return Array.from(t.values())}function Le(){for(let e of Me){let t=De(e);if(t)return Q(t)}return[]}function he(){return C(Le(),o.extraHeaders)}function q(e){return`'${e.replace(/'/g,`'"'"'`)}'`}function Be({method:e,url:t}){return o.http!=="auto"?o.http:!r2.http||e==="POST"&&/^http:\/\//i.test(t)&&r2.call("e cfg.sandbox").trim()==="false"&&r2.call("which curl").trim()?"curl":"r2"}function $e(e){let{method:t,url:n,headers:r,payload:i}=e,s=C(["Content-Type: application/json"],r),a=Be(e);if(de(`HTTP ${t} via ${a}`),a==="r2"){if(!r2.http)throw new Error("r2.http is not available in this runtime");return r2.http(t,n,s.join(`
`),i??"").body}let l=["curl","-sS"];if(o.timeout>0&&l.push("--max-time",String(o.timeout)),s.forEach(c=>l.push("-H",q(c))),t==="POST"){if(!i)throw new Error("Payload required for POST requests");let c=r2.fdump(i);return l.push("--data-binary","@"+q(c),q(n)),r2.syscmds(l.join(" ")+" 2>&1; rm "+q(c))}return l.push(q(n)),r2.syscmds(l.join(" ")+" 2>&1 || true")}function Ge(e){let t=e.split(`
`).filter(i=>i.trim()!=="");if(t.length<=1)return null;let n="",r=null;for(let i of t)try{let s=JSON.parse(i);if(s.error)return s;s.message?.content!==void 0&&(n+=s.message.content),r=s}catch{return null}return r?(r.message={role:"assistant",content:n},r):null}function ge(e){try{let t=$e(e).trim();if(t==="")return{error:"empty response"};try{return JSON.parse(t)}catch{let n=Ge(t);return n||{error:t,rawOutput:t}}}catch(t){return{error:t.message}}}function F(e,t){return ge({method:"GET",url:e,headers:t})}function ye(e,t,n){return ge({method:"POST",url:e,headers:t,payload:n})}function Z(e){return e.split("_")[0].toLowerCase()}function xe(e){if(!e.authKey)return;let t=Array.from(new Set([e.keyName,Z(e.authKey)].filter(Boolean))),n;for(let r of t){let i=L(r,e.authKey);if(i[0])return i;!n&&i[2]!=="nope"&&(n=i)}return n||L(Z(e.authKey),e.authKey)}function M(e){if(e)return typeof e=="string"?e:e.message||JSON.stringify(e)}function ve(e){return o.baseurl||e.defaultBaseUrl}function we(e,t=he()){return C(e,t)}function Je(e){return e?["Authorization: Bearer "+e]:[]}function We(e){let t=["anthropic-version: 2023-06-01"];return e?C(t,["x-api-key: "+e]):t}function Ae(e,t){switch(e.authStyle||"none"){case"bearer":return Je(t);case"anthropic":return We(t);case"none":default:return[]}}function Ye(e,t){let n=new Set;return e.filter(r=>{let i=t(r);return n.has(i)?!1:(n.add(i),!0)})}function ze(e){let t=xe(e)?.[0]||null;return{baseUrl:ve(e),headers:we(Ae(e,t))}}function Ve(e){return Ye(e,t=>t.name||t.id).map(t=>[z(t.name||t.id,30),z(""+(t.max_context_length||""),10),t.description||""].join(" ")).join(`
`)}var Qe={openai:{buildPayload:(e,t)=>({stream:!1,model:e||void 0,messages:[{role:"user",content:t}]}),parseResponse:e=>{if(e.error)throw new Error(M(e.error)||"Unknown error");if(e.choices&&e.choices[0]?.message?.content)return O(e.choices[0].message.content);throw new Error("Invalid response format")},buildUrl:e=>E(e,"chat/completions")},anthropic:{buildPayload:(e,t)=>{let n={model:e,max_tokens:5128,messages:[{role:"user",content:t}]};return X()&&(n.thinking={type:"enabled",budget_tokens:4096},n.max_tokens=16e3),o.deterministic&&!X()&&Object.assign(n,{temperature:0,top_p:0,top_k:1}),n},parseResponse:e=>{if(e.content&&Array.isArray(e.content)){let t=[];for(let n of e.content)n.text&&t.push(n.text);if(t.length>0)return O(t.join(`
`))}throw e.error?new Error(M(e.error)||"Unknown error"):new Error("Invalid response format")},buildUrl:e=>E(e,"messages")},ollama:{buildPayload:(e,t)=>{let n={stream:!1,model:e};return o.apitype==="generate"?n.prompt=t:n.messages=[{role:"user",content:t}],X()?o.think==="true"||o.think==="1"?n.think=!0:n.think=o.think:n.think=!1,o.deterministic&&(n.options={repeat_last_n:0,top_p:1,top_k:1,temperature:0,repeat_penalty:1,seed:123}),n},parseResponse:e=>{if(e.error)throw new Error(M(e.error));if(typeof e.response=="string")return O(e.response);if(e.message?.content)return O(e.message.content);throw new Error(JSON.stringify(e))},buildUrl:e=>E(e,"api/"+o.apitype)},gemini:{buildPayload:(e,t)=>{let n={contents:[{parts:[{text:t}]}]},r={};return o.deterministic&&Object.assign(r,{temperature:0,topP:1,topK:1}),o.think!==""&&(te()?r.thinkingConfig={thinkingBudget:0}:r.thinkingConfig={thinkingBudget:8192}),Object.keys(r).length>0&&(n.generationConfig=r),n},parseResponse:e=>{if(e.candidates&&e.candidates[0]?.content?.parts){let n=e.candidates[0].content.parts.filter(r=>!r.thought&&r.text).map(r=>r.text);if(n.length>0)return O(n.join(`
`))}throw e.error?new Error(M(e.error)):(console.log(JSON.stringify(e)),new Error("Invalid response format"))},buildUrl:(e,t,n)=>E(e,`v1beta/models/${t}:generateContent?key=${n}`),requiresUrlApiKey:!0}};function v(e,t="",n){return{apiStyle:"openai",defaultBaseUrl:e,defaultModel:t,authKey:n,authStyle:n?"bearer":"none"}}var be=v("http://127.0.0.1:8000/v1"),ke={defaultModel:"claude-sonnet-5-5",defaultBaseUrl:"https://api.anthropic.com/v1",authKey:"ANTHROPIC_API_KEY",authStyle:"anthropic",apiStyle:"anthropic"},B={anthropic:ke,claude:{...ke,keyName:"claude"},openai:v("https://api.openai.com/v1","gpt-4o-mini","OPENAI_API_KEY"),openapi:be,vllm:be,ollama:{defaultModel:"qwen2.5-coder:latest",defaultBaseUrl:"http://localhost:11434",authStyle:"none",apiStyle:"ollama"},ollamacloud:{defaultModel:"gpt-oss:120b",defaultBaseUrl:"https://ollama.com",authKey:"OLLAMA_API_KEY",keyName:"ollamacloud",authStyle:"bearer",apiStyle:"ollama"},zen:{...v("https://opencode.ai/zen/v1","big-pickle","OPENCODE_API_KEY"),keyName:"zen",hardcodedModels:["big-pickle","glm-5","kimi-k2.5"]},gemini:{defaultModel:"gemini-2.5-flash",defaultBaseUrl:"https://generativelanguage.googleapis.com",authKey:"GEMINI_API_KEY",authStyle:"none",apiStyle:"gemini",hardcodedModels:["gemini-2.0-flash","gemini-2.0-flash-lite","gemini-2.5-pro","gemini-2.5-flash","gemini-2.5-flash-lite"]},mistral:v("https://api.mistral.ai/v1","codestral-latest","MISTRAL_API_KEY"),xai:{...v("https://api.x.ai/v1","grok-beta","XAI_API_KEY"),hardcodedModels:["grok-2","grok-beta"]},lmstudio:v("http://127.0.0.1:1234/v1","local-model"),deepseek:{...v("https://api.deepseek.com/v1","deepseek-coder","DEEPSEEK_API_KEY"),hardcodedModels:["deepseek-coder","deepseek-chat"]},openrouter:v("https://openrouter.ai/api/v1","openai/gpt-4o-mini","OPENROUTER_API_KEY"),groq:v("https://api.groq.com/openai/v1","llama-3.3-70b-versatile","GROQ_API_KEY")};function $(e){return B[e]}function ee(){return Object.keys(B)}function Ee(e){let t=$(e);if(!t)throw new Error(`Unknown provider: ${e}`);if(t.apiStyle==="gemini")return"";let{baseUrl:n,headers:r}=ze(t),i=t.apiStyle==="ollama",s=E(n,i?"api/tags":"models"),a=F(s,r),l=M(a.error);if(l)return console.error(l),"error invalid response";if(i)return a.models?.map(f=>f.name).join(`
`)||"";let c=a.data||[];return e==="mistral"?Ve(c):c.map(f=>f.id).join(`
`)}function te(){return o.think==="false"||o.think==="0"}function X(){return o.think!==""&&!te()}function Xe(e,t,n){let r=e;return o.think!==""&&n==="openai"&&(te()?(r+=' Answers directly and concisely, without showing any thinking steps or internal reasoning. Never include phrases like "Let me think".',r+=" /no_think"):r="Think step by step and explain the reasoning process, When answering, first output your reasoning inside <think> and </think> tags, then give the final answer."+r),t?r:o.prompt+Ze()+r}function Ze(){return`
.Translate the code into `+o.language+` programming language
`}function et(e,t,n,r){let i=o.model||e.defaultModel,s=Xe(n,r,e.apiStyle),a=xe(e);if(t.requiresUrlApiKey&&a?.[1]&&e.authKey)return`Cannot read ~/.r2ai.${Z(e.authKey)}-key`;let l=t.buildPayload(i,s),c=Ae(e,a?.[0]||null);e.apiStyle==="ollama"&&c.push("Accept: application/x-ndjson");let f=we(c),u=t.buildUrl(ve(e),i,a?.[0]||void 0);try{return t.parseResponse(ye(u,f,JSON.stringify(l)))}catch(d){return"ERROR: "+d.message}}function Oe(e,t){let n=$(o.api);return n?et(n,Qe[n.apiStyle],e,t):`Unknown value for 'decai -e api'. Available: ${ee().join(", ")}`}function tt(){return Object.fromEntries(Object.entries(B).filter(([,e])=>e.authKey).map(([e,t])=>[e,t.authKey]))}function L(e,t){let n=r2.cmd("'%"+t).trim();if(!n.includes("=")&&n!=="")return[n.trim(),null,"env"];let r=e.toLowerCase(),i=D;if(H(i)){let a=r2.cmd("'cat "+i),l=pe(a);if(r in l)return[l[r],null,"txt"]}let s="~/.r2ai."+r+"-key";if(H(s)){let a=r2.cmd("'cat "+s);return a===""?[null,"Cannot read "+s,"no"]:[a.trim(),null,"file"]}return[null,"Not available","nope"]}function Pe(){j(R,D),r2.cmd("'ed "+D)}function ne(){Object.entries(tt()).forEach(([e,t])=>{let n=L(e,t)[2];console.log(n,"	",e)})}function Ie(e){let t=$(e);if(!t){console.error(`Unknown provider: ${e}`);return}try{let n=Ee(e);n&&console.log(n),t.hardcodedModels&&t.hardcodedModels.forEach(r=>console.log(r)),e==="mistral"&&console.log("ministral-8b-latest"),!n&&!t.hardcodedModels&&console.log(t.defaultModel)}catch(n){let r=n;console.error(`Error listing models for ${e}:`,r.message),console.log(t.defaultModel)}}var oe=!1;function nt(e){return e==="true"||e==="1"}function S(e){let t=o;return{get:()=>t[e],set:n=>{t[e]=nt(n)}}}function _(e){let t=o;return{get:()=>t[e],set:n=>{t[e]=n}}}function ot(e){let t=e.trim();return t==="chat"?"chat":t==="generate"?"generate":null}var Re={pipeline:{get:()=>o.pipeline,set:e=>{o.pipeline=e;try{o.decopipe=JSON.parse(r2.cmd("cat "+e))}catch(t){console.error(t)}}},model:{get:()=>o.model,set:e=>{e==="?"?Ie(o.api):o.model=e.trim()}},deterministic:S("deterministic"),files:S("useFiles"),think:{get:()=>o.think||"false",set:e=>{o.think=e}},apitype:{get:()=>o.apitype,set:e=>{let t=ot(e);t?o.apitype=t:console.error("Invalid apitype. Use chat or generate.")}},debug:S("debug"),http:{get:()=>o.http,set:e=>{let t=e.trim();t==="auto"||t==="r2"||t==="curl"?o.http=t:console.error("Invalid http backend. Use auto, r2 or curl.")}},timeout:{get:()=>o.timeout,set:e=>{o.timeout=Math.max(0,parseInt(e,10)||0)}},api:{get:()=>o.api,set:e=>{e==="?"?console.error(ee().join(`
`)):o.api=e}},lang:_("language"),hlang:_("humanLanguage"),cache:S("cache"),cmds:_("commands"),tts:S("tts"),yolo:S("yolo"),prompt:_("prompt"),ctxfile:_("contextFile"),baseurl:_("baseurl"),headers:{get:()=>me(o.extraHeaders),set:e=>{o.extraHeaders=Q(e)}},maxtokens:{get:()=>o.maxInputTokens,set:e=>{o.maxInputTokens=parseInt(e,10)||-1}}};function rt(){let e={host:o.host,port:o.port,lastOutput:o.lastOutput};Object.assign(o,I,e),o.decopipe={...I.decopipe},o.extraHeaders=[...I.extraHeaders]}function it(e){let t=e.trim();return!t||t.startsWith("#")?null:t.startsWith("decai -e ")?t.slice(9).trim():t}function P(e){let t=e.indexOf("="),n=t===-1?e:e.slice(0,t),r=t===-1?void 0:e.slice(t+1),i=Re[n];if(!i){console.error("Unknown config key");return}typeof r<"u"?i.set(r):console.log(i.get())}function Ce(){Object.entries(Re).forEach(([e,t])=>{let n=t.get();console.log("decai -e "+e+"="+n)})}function Se(){if(rt(),!H(N))return;let e=r2.call("cat "+N);for(let t of e.split(/\r?\n/)){let n=it(t);n&&n[0]!="#"&&P(n)}}function _e(){oe||(Se(),oe=!0)}function Te(){j(R,N),r2.cmd("'ed "+N),Se(),oe=!0}function p(e,t,n=!1){let r=(t||"").replace(/`/g,""),i=e.replace(/'/g,"");if(o.api==="r2"||o.api==="r2ai"){let a=se(".pdc.txt");ue(a,r);let l=i.startsWith("-")?i:["-i",a,i].join(" "),c=o.baseurl||o.host+":"+o.port,f=E(c,"cmd/"+encodeURIComponent(l)),u=F(f,[]);return u.error?`Error: ${u.error}`:u.result||JSON.stringify(u)||"Cannot curl, use r2ai-server or r2ai -w"}if(i.startsWith("-"))return"";let s=i+`:
`+r;return o.maxInputTokens>0&&s.length>o.maxInputTokens&&(s=s.slice(0,o.maxInputTokens)),Oe(s,n)}function Ne(e){let t=r2.cmd("e scr.color");r2.cmd("e scr.color=0");try{return e()}finally{r2.cmd("e scr.color="+t)}}function Ue(){let e="",t=n=>e+=" "+A+" "+n+`
`;e+="Usage: "+A+` (-h) ...
`,e+="Version: "+re+`
`,t("-a [query]    - solve query with auto mode"),t("-b [url]      - set base URL (alias for decai -e baseurl)"),t("-d [f1 ..]    - decompile given functions"),t("-dd [..]      - same as above, but ignoring cache"),t("-dD [query]   - decompile current function with given extra query"),t("-dr           - decompile function and its called ones (recursive)"),t("-e            - display and change eval config vars"),t("-E            - edit and run decai.txt"),t("-h            - show this help"),t("-H            - help setting up r2ai"),t("-i [f] [q]    - include given file and query"),t("-k            - list API key status"),t("-K            - edit apikeys.txt"),t("-m [model]    - use -m? or -e model=? to list the available models"),t("-n            - suggest better function name"),t("-p [provider] - same as decai -e api (will be provider)"),t("-q [text]     - query language model with given text"),t("-Q [text]     - query on top of the last output"),t("-r [prompt]   - change role prompt (same as: decai -e prompt)"),t("-R            - reset role prompt to default prompt"),t("-s            - function signature"),t("-v            - show local variables"),t("-V            - find vulnerabilities"),t("-x[*]         - eXplain current function (-x* for r2 script)"),r2.log(e.trim())}function G(e,t,n,r){if(n){let a=r2.cmd("anos").trim();if(a.length>0)return a}let i="";if(r){let a=r2.cmd("s");i+=`## Context functions:
`;let l=r2.cmdAt("axff~^C[2]~$$",a);for(let c of l.split(/\n/g))i+=r2.cmd("pdc@"+c);r2.cmd("s "+a)}let s=t?" "+e:"";try{let a=e.slice(2).trim(),l="";o.contextFile!==""&&r2.cmd2("test -f "+o.contextFile).value===0&&(l+=`## Context:
[START]
`+r2.cmd("cat "+o.contextFile)+`
[END]
`);let{body:c,count:f}=Ne(()=>{let d=`## Before:
`,w=0;for(let x of o.commands.split(",")){if(x.trim()==="")continue;let T=t||a.trim().length===0?x:x+"@@= "+a,U=r2.cmd(T);U.length>5&&(d+="Output of "+x+`:
[START]
`+U+`
[END]
`,w++)}return d+=`## After:
`,{body:d,count:w}});if(f===0){console.error("Nothing to do.");return}let u="";if(o.decopipe.use){let d=o.model;try{let w=o.decopipe[o.decopipe.default],x=l+c;for(let T of w.pipeline){T.model&&(o.model=T.model);let U=T.query+". "+w.globalQuery;u=p(U,x,!0),o.debug&&console.log(`QUERY
`,U,`
INPUT
`,x,`
OUTPUT
`,u),x=u}u=x}finally{o.model=d}}else{let d=s;l+=c+i,u=p(d,l,!1),o.lastOutput=u}return n&&u.length>1&&r2.call("ano=base64:"+V(u)),u.startsWith("```")&&(u=u.replace(/```.*\n/,"").replace(/```$/,"")),u.trim()}catch(a){let l=a;console.error(l,l.stack);return}}function st(){let e=Ne(()=>"[START]"+o.commands.split(",").map(r=>r2.cmd(r)).join(`
`)+"[END]"),n=p("Analyze function calls, references, comments and strings, loops and ignore registers and memory accesses. Explain the purpose of this function in a single short sentence. /no_think Do not introduce or argue the response, translation of the explanation in "+o.humanLanguage,e,!0).trim().split(/\n/g);return n[n.length-1].trim()}function at(){let e=o.language,t=r2.cmd("afv;pdc");o.language="C";let n="'afs "+p("analyze the uses of the arguments and return value to infer the signature, identify which is the correct type for the return. Do NOT print the function body, ONLY output the function signature, like if it was going to be used in a C header",t,!1),r=n.indexOf("{");return r!==-1&&(n=n.substring(0,r)),o.language=e,n}function lt(e,t){let n=[];for(;;){let r=Y.auto;if(n.length>0){r+=`## Command Results

`;for(let s of n){let a=JSON.parse(s);r+="### "+a.command+"\n\n```\n"+a.response+"\n```\n"}}r+=`

## User Prompt

`+e,o.debug&&console.log(`#### input
`,r,`
#### /input`),console.log("Thinking...");let i=p("",r,!0);o.debug&&console.log(`#### output
`,i,`
#### /output`);try{let s=JSON.parse(ce(le(O(i))));if(s.action==="r2cmd"||s.action==="response"||s.action===s.command){let a=s.command||"";s.reason&&(console.log("[r2cmd] Reasoning: "+s.reason),o.tts&&(r2.syscmd("pkill say"),r2.syscmd("say -v Alex -r 250 '"+s.reason.replace(/'/g,"")+"' &"))),console.log("[r2cmd] Action: "+s.description),console.log("[r2cmd] Command: "+a);let l=a;o.yolo||(l=ct(a,t)),console.log("[r2cmd] Running: "+l);let c=r2.cmd2(l),f=c.logs?c.logs.map(w=>w.type+": "+w.message).join(`
`):"",u=(c.res+f).trim();console.log(u);let d=ae(u);o.debug&&console.log(`<r2output>
`,d,`
<(r2output>`),n.push(JSON.stringify({action:"response",command:l,description:s.description,response:d}))}else if(s.action==="reply"){console.log(`Done
`,s.response);break}else{console.log(`Unknown response
`,JSON.stringify(i));break}}catch(s){let a=i.indexOf('response": "');if(a!==-1){let l=i.slice(a+12).replace(/\\n/g,`
`).replace(/\\/g,"");console.log(l)}else console.log(i),console.error(s);break}}}function ct(e,t){for(;;){let n=r2.cmd("'?ie Tweak command? ('?' for help)").trim();if(n==="q!"){console.error("Break!");break}if(n==="?"){ut();continue}else if(n.startsWith(":")){console.log(r2.cmd(n.slice(1)));continue}else if(n.startsWith("-e")){t(n);continue}else{if(n==="!")return"?e do NOT execute '"+e+"' again, continue without it";if(n.startsWith("!")){console.log(r2.syscmd(n.slice(1)));continue}else{if(n==="q")return"?e All data collected!. Do not call more commands, reply the solutions";if(n){let r=n.indexOf("#");return r!==-1?n.slice(0,r).trim():n}else return e}}}return e}function ut(){console.log(" '!'     do not run this command"),console.log(" '!c'    run system command"),console.log(" 'q'     to quit auto and try to solve"),console.log(" 'q!'    quit auto without solving"),console.log(" 'c # C' use given command with comment"),console.log(" ':c'    run r2 command without feeding auto"),console.log(" '-e'    set decai configuration variables")}function dt(e){return e.slice(2).trim()}function J(){return r2.cmd("afi.").trim().length>0}var W="Cannot find function at current offset";function He(e,t){if(e===""||!e.startsWith("-")){Ue();return}let n="",r=e[1],i=dt(e);switch(r){case"H":console.log(Y.decai);break;case"a":lt(i,t);break;case"m":{i==="="?P("model="):i?P("model="+i):P("model");break}case"n":case"f":{if(!J()){n=W;break}n=r2.cmd("axff~$[3]");let s=r2.cmd("fd.").trim().split(/\n/).filter(a=>!a.startsWith("secti")).join(",");n=p("give me a better name for this function. the output must be: 'afn NEWNAME'. do not include the function code, only the afn line. consider: "+s,n,!1).trim(),n+=" @ "+r2.cmd("?v $FB").trim();break}case"v":{if(!J()){n=W;break}n=r2.cmd("afv;pdc"),n=p("guess a better name and type for each local variable and function argument taking using. output an r2 script using afvn and afvt commands",n,!1);break}case"i":{let s=i.split(/\s+/).filter(Boolean);if(s.length>=2){let a=s[0],l=s.slice(1).join(" "),c=r2.cmd("cat "+a);console.log(p(l,c,!0))}else console.log("Use: decai -i [file] [query ...]");break}case"p":{i?P("api="+i):ne();break}case"r":{i?o.prompt=i:console.log(o.prompt);break}case"R":o.prompt=K;break;case"s":if(!J()){n=W;break}n=at();break;case"V":n=p("find vulnerabilities, dont show the code, only show the response, provide a sample exploit",o.lastOutput,!1);break;case"K":Pe();break;case"E":Te();break;case"k":ne();break;case"b":{i?P("baseurl="+i):console.log(o.baseurl);break}case"e":{i?P(i):Ce();break}case"q":try{n=p(i,null,!0)}catch(s){let a=s;console.error(a,a.stack)}break;case"Q":n=p(i,o.lastOutput,!1);break;case"x":if(!J()){n=W;break}n=st(),(e[2]==="*"||e[2]==="r")&&(n="'CC "+n);break;case"d":e[2]==="r"?n=G(e.slice(2),!0,o.cache,!0)||"":e[2]==="d"?n=G(e,!1,!1,!1)||"":e[2]==="D"?n=G(e,!0,!1,!1)||"":n=G(e,!1,o.cache,!1)||"";break;default:Ue();break}return n||void 0}function qe(e){_e();let t=He(e,qe);return t&&r2.log(t),!0}function pt(){r2.unload("core",A),r2.plugin("core",function(){function e(t){if(t.startsWith(A)){let n=t.slice(A.length).trim();return qe(n)}return!1}return{name:A,license:"MIT",desc:"r2 decompiler based on r2ai",call:e}})}pt();
