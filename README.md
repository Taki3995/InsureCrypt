# InsureCrypt

Aplicación de consola para la gestión segura de pólizas de seguros (práctica final de Criptografía y Seguridad Informática, UC3M). Los clientes se registran, contratan pólizas y las consultan.

Este fichero explica solo cómo instalar y ejecutar el proyecto. La estructura, las decisiones de diseño, las pruebas y las limitaciones están en [CAMBIOS.md](CAMBIOS.md).

## Dependencias

Las versiones están fijadas en `requirements.txt`. El entorno de referencia es Python 3.11.

| Librería | Versión | Uso |
|---|---|---|
| `cryptography` | 42.0.5 | Única librería criptográfica: AES-GCM, PBKDF2, HMAC, ECDSA y X.509 (backend OpenSSL) |
| `pytest` | 8.1.1 | Pruebas |
| `ruff` | 0.3.5 | Linter |

## Ejecución con Docker (recomendada)

Se recomienda usar VS Code, desde Windows con WSL.

1. Instalar Docker Desktop para el sistema operativo desde [docker.com](https://www.docker.com/products/docker-desktop/).
2. Abrir Docker Desktop e iniciar sesión, y esperar a que el servicio esté activo.
3. En VS Code, instalar la extensión **Dev Containers**.
4. Pulsar F1 y elegir **"Dev Containers: Reopen in Container"**. El proyecto se abrirá en el contenedor.
5. En la terminal del contenedor:
   ```bash
   pytest -v              # ejecutar todas las pruebas
   python src/main.py     # ejecutar la aplicación
   ```

Si abrir el contenedor da error, lo más probable es que sea un problema de WSL. Se puede reiniciar WSL desde PowerShell:

```powershell
wsl --shutdown
wsl --update
wsl -d Ubuntu
```

Si aun así no funciona, se puede ejecutar todo directamente desde PowerShell, en la carpeta del proyecto:

```powershell
docker build -t insurecrypt -f .devcontainer/Dockerfile .
docker run --rm -v "${PWD}:/app" -w /app insurecrypt python -m pytest -v
docker run --rm -it -v "${PWD}:/app" -w /app insurecrypt python src/main.py
```

## Alternativa con entorno virtual (Python 3.11)

```bash
python -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate
pip install -r requirements.txt
pytest -v
python src/main.py
```

En Windows, fuera de Docker, se salta una prueba y no se comprueban los permisos 600 del fichero de clave: 70 pruebas pasan y 1 se salta.

## Uso

1. **Primer arranque.** Se pide crear la **contraseña maestra** de la aseguradora (mínimo 12 caracteres) y confirmarla. En los siguientes arranques se pide la misma.
2. **Registrar cliente.** DNI/ID y contraseña: entre 12 y 128 caracteres, sin contener el DNI. Los espacios cuentan.
3. **Iniciar sesión.** Desde el panel del cliente se puede contratar una póliza (vida, coche u hogar) o consultar las propias.

La aplicación genera las carpetas `keys/` y `data/`, que están excluidas del repositorio. Para empezar de cero, basta con borrarlas.

## Pruebas

```bash
pytest -v        # 71 pruebas
ruff check .     # linter
```
