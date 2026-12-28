-- Autor: Athan Espinoza

-- Tope de fallos por cuenta en 24 h: el de cada desafío (0052) se reiniciaba
-- abriendo otro.
alter table device_challenges add column created_at timestamptz not null default now();
