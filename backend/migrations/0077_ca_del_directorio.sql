-- Autor: Athan Espinoza

-- Certificado (público) de la CA que firma el del directorio, en PEM. Se suma
-- a las del sistema para no tener que desactivar la verificación TLS.
alter table directory_sync_config add column ca_pem text;
