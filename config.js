// Public browser configuration. This key is safe to expose only when RLS is enabled.
window.BOMBA_SUPABASE_CONFIG = {
  url: 'https://ifcawjyumzzslhtcoeeh.supabase.co',
  publishableKey: 'sb_publishable_wEgQTvc9XRA6-W392BlKMg_vtyP5Z09'
};


// Security shim: app_state_sections is read only through a server-side,
// permission-filtered RPC. Keep the existing frontend query chain compatible.
(function installOrheiFilteredStateReader(){
  const sdk=window.supabase;
  if(!sdk||typeof sdk.createClient!=='function'||sdk.__orheiFilteredStateReader)return;
  sdk.__orheiFilteredStateReader=true;
  const originalCreateClient=sdk.createClient.bind(sdk);

  sdk.createClient=function(...args){
    const client=originalCreateClient(...args);
    if(client.__orheiFilteredStateReader)return client;
    client.__orheiFilteredStateReader=true;

    const originalFrom=client.from.bind(client);
    client.from=function(table){
      const builder=originalFrom(table);
      if(table!=='app_state_sections')return builder;

      builder.select=function(){
        const state={keys:null,single:false};
        const filteredQuery={
          in(column,values){
            if(column==='section_key'&&Array.isArray(values))state.keys=values;
            return filteredQuery;
          },
          eq(column,value){
            if(column==='section_key')state.keys=[value];
            return filteredQuery;
          },
          maybeSingle(){
            state.single=true;
            return filteredQuery;
          },
          single(){
            state.single=true;
            return filteredQuery;
          },
          then(resolve,reject){
            return client.rpc('load_app_state_sections',{p_keys:state.keys}).then(({data,error})=>{
              const rows=Array.isArray(data)?data:[];
              const response={
                data:state.single?(rows.length?rows[0]:null):rows,
                error:error||null,
                count:rows.length,
                status:error?400:200,
                statusText:error?.message||'OK'
              };
              return typeof resolve==='function'?resolve(response):response;
            },reject);
          },
          catch(reject){
            return filteredQuery.then(undefined,reject);
          },
          finally(callback){
            return filteredQuery.then(
              value=>Promise.resolve(typeof callback==='function'?callback():undefined).then(()=>value),
              error=>Promise.resolve(typeof callback==='function'?callback():undefined).then(()=>{throw error;})
            );
          }
        };
        return filteredQuery;
      };
      return builder;
    };

    // The app listens for app_state_sections Postgres Changes. Replace only
    // that subscription with a payload-free Broadcast invalidation event.
    const originalChannel=client.channel.bind(client);
    client.channel=function(topic,config){
      const channel=originalChannel(topic,config);
      const originalOn=channel.on.bind(channel);
      channel.on=function(type,filter,callback){
        if(type==='postgres_changes'
          &&filter?.schema==='public'
          &&filter?.table==='app_state_sections'){
          return originalOn('broadcast',{event:'app_state_sections_changed'},callback);
        }
        return originalOn(type,filter,callback);
      };
      return channel;
    };
    return client;
  };
})();
