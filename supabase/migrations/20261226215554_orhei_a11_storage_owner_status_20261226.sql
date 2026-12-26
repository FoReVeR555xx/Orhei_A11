drop policy if exists "Site template assets deletable by owners" on storage.objects;
drop policy if exists "Site template assets readable by owners" on storage.objects;
drop policy if exists "Site template assets updatable by owners" on storage.objects;
drop policy if exists "Site template assets uploadable by owners" on storage.objects;
create policy "Active owners delete site template assets" on storage.objects
for delete to authenticated using (bucket_id='site-assets' and name like 'templates/%' and orhei_private.is_site_owner());
create policy "Active owners read site template assets" on storage.objects
for select to authenticated using (bucket_id='site-assets' and name like 'templates/%' and orhei_private.is_site_owner());
create policy "Active owners update site template assets" on storage.objects
for update to authenticated using (bucket_id='site-assets' and name like 'templates/%' and orhei_private.is_site_owner())
with check (bucket_id='site-assets' and name like 'templates/%' and orhei_private.is_site_owner());
create policy "Active owners upload site template assets" on storage.objects
for insert to authenticated with check (bucket_id='site-assets' and name like 'templates/%' and orhei_private.is_site_owner());
