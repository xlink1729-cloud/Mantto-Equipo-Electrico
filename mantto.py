import logging
from datetime import datetime, timedelta, timezone
from html import escape as esc_html
from io import BytesIO
from xml.sax.saxutils import escape as esc_xml

import bcrypt
import numpy as np
import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import streamlit as st
from reportlab.lib import colors
from reportlab.lib.pagesizes import letter, landscape
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.platypus import SimpleDocTemplate, Paragraph, Table, TableStyle
from sqlalchemy import create_engine, text

try:
    from zoneinfo import ZoneInfo
    TZ_LOCAL = ZoneInfo("America/Monterrey")
except Exception:  # sin tzdata: Monterrey es UTC-6 fijo desde 2022
    TZ_LOCAL = timezone(timedelta(hours=-6))

st.set_page_config(
    page_title="Mantenimiento Bombas & Motores",
    page_icon="🌊",
    layout="wide"
)

# Configurar logging interno para no mostrar trazas de error al usuario
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("mantto")


# ---------------------------------------------------------
# CONSTANTES Y UMBRALES (un solo lugar para ajustarlos)
# ---------------------------------------------------------
UMBRALES = {
    # Desbalance de voltaje: NEMA MG 1 (>1% exige derateo del motor)
    "desb_v_adv": 1.0,
    "desb_v_crit": 2.0,
    # Desbalance de corriente: criterio práctico de planta (no es límite NEMA)
    "desb_i_adv": 5.0,
    "desb_i_crit": 10.0,
    # Factor de carga: crítico = factor de servicio del motor (115% si no hay dato)
    "fc_adv": 100.0,
    "fc_crit_default": 115.0,
    # Termografía (°C)
    "termo_hot_adv": 70.0,
    "termo_hot_crit": 85.0,
    "termo_spread_adv": 5.0,
    "termo_spread_crit": 15.0,
    # Aislamiento (IEEE Std 43) - validar mínimos con el tipo de devanado
    "aisl_r40_crit": 1.0,
    "aisl_r40_alerta": 5.0,
    "aisl_r40_excelente": 100.0,
    "aisl_pi_min": 2.0,
    "aisl_pi_crit": 1.0,
    "aisl_pi_ignorar_si_r1min_mayor": 5000.0,
}

ESTATUS_CATALOGO = ["Operativo", "En Mantenimiento", "Fuera de Servicio", "Standby", "Baja"]
ESTATUS_EVENTO_ACTIVO = ("Abierto", "En Revisión")
# Bloqueo (LOTO) por mantenimiento programado: no es una falla, así que no cuenta como alerta
TIPO_BLOQUEO = "Bloqueo / mantenimiento programado"
TIPOS_EVENTO = [
    "Desconexión por daño mecánico",
    "Falla eléctrica / Sobrevoltaje",
    "Paro de emergencia",
    "Mantenimiento no programado",
    "Fuga o Sobrecalentamiento",
    TIPO_BLOQUEO,
    "Otro",
]
# Frecuencias de revisión (días) para el panel de pendientes; se pueden cambiar en el propio panel
FRECUENCIAS_DIAS = {"inspeccion": 30, "termografia": 90, "aislamiento": 365}
DIAS_EVENTO_ANTIGUO = 7
SEVERIDADES = ["Baja", "Media", "Alta", "Crítica"]
MAX_INTENTOS = 3
TIEMPO_BLOQUEO_MINUTOS = 15


# ---------------------------------------------------------
# UTILIDADES GENERALES
# ---------------------------------------------------------
def ahora() -> datetime:
    """Fecha/hora local de Monterrey (sin tzinfo, para guardar en la BD)."""
    return datetime.now(TZ_LOCAL).replace(tzinfo=None)


def hoy():
    return ahora().date()


def _f(valor, default=0.0) -> float:
    """Convierte a float; si es None/NaN regresa el default."""
    try:
        v = float(valor)
    except (TypeError, ValueError):
        return default
    return default if np.isnan(v) else v


def _s(valor) -> str:
    """Convierte a texto; None/NaN -> cadena vacía."""
    if valor is None:
        return ""
    try:
        if pd.isna(valor):
            return ""
    except (TypeError, ValueError):
        pass
    return str(valor)


def flash(mensaje: str, tipo: str = "success"):
    """Guarda un mensaje para mostrarlo después del st.rerun()."""
    st.session_state["_flash"] = (tipo, mensaje)


def mostrar_flash():
    item = st.session_state.pop("_flash", None)
    if item:
        tipo, mensaje = item
        getattr(st, tipo, st.info)(mensaje)


def form_key(base: str) -> str:
    """Llave de formulario con contador: al incrementarlo el formulario se limpia."""
    return f"{base}_{st.session_state.get(f'_n_{base}', 0)}"


def reset_form(base: str):
    st.session_state[f"_n_{base}"] = st.session_state.get(f"_n_{base}", 0) + 1


def limpiar_cache():
    st.cache_data.clear()
    st.session_state.pop("pdf_catalogo", None)
    for k in [k for k in list(st.session_state.keys()) if str(k).startswith("pdf_hv_")]:
        st.session_state.pop(k, None)


def validar_password(pwd: str):
    """Devuelve un mensaje de error o None si la contraseña es aceptable."""
    if len(pwd) < 8:
        return "La contraseña debe tener al menos 8 caracteres."
    if not any(c.isalpha() for c in pwd) or not any(c.isdigit() for c in pwd):
        return "La contraseña debe incluir letras y números."
    return None


# ---------------------------------------------------------
# CONEXIÓN A NEON POSTGRESQL (CON AUTORECUPERACIÓN)
# ---------------------------------------------------------
@st.cache_resource
def get_db_engine():
    db_url = st.secrets["postgres"]["url"]
    if db_url.startswith("postgres://"):
        db_url = db_url.replace("postgres://", "postgresql://", 1)

    if "sslmode" not in db_url:
        separador = "&" if "?" in db_url else "?"
        db_url += f"{separador}sslmode=require"

    return create_engine(
        db_url,
        pool_pre_ping=True,   # Chequea si la conexión sigue viva
        pool_recycle=300,     # Recicla la conexión cada 5 min
        pool_timeout=30,
        connect_args={
            "keepalives": 1,
            "keepalives_idle": 30,
            "keepalives_interval": 10,
            "keepalives_count": 5
        }
    )


engine = get_db_engine()


# ---------------------------------------------------------
# CONTROL DE SEGURIDAD & BCRYPT
# ---------------------------------------------------------
@st.cache_resource
def get_dummy_hash() -> str:
    """Hash de relleno (se calcula una sola vez) contra Timing Attacks."""
    return bcrypt.hashpw(b"dummy_password", bcrypt.gensalt(rounds=12)).decode("utf-8")


def hash_password(password: str) -> str:
    """Genera un hash seguro usando Bcrypt con salting automático (rounds=12)."""
    salt = bcrypt.gensalt(rounds=12)
    return bcrypt.hashpw(password.encode("utf-8"), salt).decode("utf-8")


def check_password(password: str, hashed_password: str) -> bool:
    """Compara una contraseña introducida con el hash de la BD de forma segura."""
    try:
        return bcrypt.checkpw(password.encode("utf-8"), hashed_password.encode("utf-8"))
    except Exception:
        return False


# ---------------------------------------------------------
# INICIALIZACIÓN DE LA BASE DE DATOS (se ejecuta UNA vez por proceso)
# ---------------------------------------------------------
@st.cache_resource
def inicializar_bd():
    tablas = [
        """
        CREATE TABLE IF NOT EXISTS inspecciones_bombas (
            id SERIAL PRIMARY KEY,
            fecha DATE,
            equipo VARCHAR(100),
            tipo VARCHAR(50),
            v_ab FLOAT, v_bc FLOAT, v_ca FLOAT,
            desbalance_v_ff FLOAT,
            v_an FLOAT, v_bn FLOAT, v_cn FLOAT,
            desbalance_v_fn FLOAT,
            i_a FLOAT, i_b FLOAT, i_c FLOAT,
            desbalance_i FLOAT,
            factor_carga FLOAT DEFAULT 0.0,
            estado VARCHAR(20),
            tecnico VARCHAR(100),
            observaciones TEXT
        );
        """,
        """
        CREATE TABLE IF NOT EXISTS usuarios (
            id SERIAL PRIMARY KEY,
            username VARCHAR(50) UNIQUE NOT NULL,
            password_hash VARCHAR(255) NOT NULL,
            nombre VARCHAR(100),
            rol VARCHAR(20) DEFAULT 'tecnico',
            intentos_fallidos INT DEFAULT 0,
            bloqueado_hasta TIMESTAMP WITHOUT TIME ZONE DEFAULT NULL,
            activo BOOLEAN DEFAULT TRUE
        );
        """,
        """
        CREATE TABLE IF NOT EXISTS registro_eventos (
            id SERIAL PRIMARY KEY,
            fecha_hora TIMESTAMP,
            equipo VARCHAR(100),
            tipo_evento VARCHAR(100),
            severidad VARCHAR(20),
            descripcion TEXT,
            accion_tomada TEXT,
            estatus VARCHAR(30),
            reportado_por VARCHAR(100)
        );
        """,
        """
        CREATE TABLE IF NOT EXISTS catalogo_equipos (
            id SERIAL PRIMARY KEY,
            codigo_equipo VARCHAR(100) NOT NULL,
            ubicacion VARCHAR(150),
            marca_modelo VARCHAR(100),
            no_serie VARCHAR(100) UNIQUE NOT NULL,
            frame VARCHAR(50),
            balero_superior VARCHAR(50),
            balero_inferior VARCHAR(50),
            potencia_hp FLOAT,
            voltaje_nom FLOAT,
            corriente_nom FLOAT,
            rpm INT,
            factor_servicio FLOAT,
            breaker_amp FLOAT,
            overload_setting FLOAT,
            calibre_cable VARCHAR(50),
            material_conductor VARCHAR(50),
            conductores_por_fase INT DEFAULT 1,
            distancia_m FLOAT,
            estatus VARCHAR(30) DEFAULT 'Operativo',
            observaciones TEXT
        );
        """,
        """
        CREATE TABLE IF NOT EXISTS inspecciones_termograficas (
            id SERIAL PRIMARY KEY,
            equipo_id VARCHAR(100) NOT NULL,
            fecha_inspeccion DATE NOT NULL,
            punto_medicion VARCHAR(100) NOT NULL,
            hot_spot NUMERIC(5, 2) NOT NULL,
            spot_1 NUMERIC(5, 2),
            spot_2 NUMERIC(5, 2),
            spot_3 NUMERIC(5, 2),
            desbalance_max NUMERIC(5, 2),
            delta_hotspot NUMERIC(5, 2),
            estado VARCHAR(20) NOT NULL,
            observaciones TEXT,
            tecnico VARCHAR(100),
            etiquetas VARCHAR(200),
            temp_ambiente NUMERIC(5, 2),
            emisividad NUMERIC(3, 2),
            delta_ambiente NUMERIC(5, 2)
        );
        """,
        """
        CREATE TABLE IF NOT EXISTS pruebas_aislamiento (
            id SERIAL PRIMARY KEY,
            fecha_hora TIMESTAMP,
            equipo VARCHAR(100),
            voltaje_prueba_v INT,
            temp_devanado_c FLOAT,
            r_30s_mohm FLOAT,
            r_1min_mohm FLOAT,
            r_10min_mohm FLOAT,
            r_40c_mohm FLOAT,
            dar FLOAT,
            pi FLOAT,
            diagnostico VARCHAR(100),
            observaciones TEXT,
            realizado_por VARCHAR(100)
        );
        """,
        """
        CREATE TABLE IF NOT EXISTS movimientos_equipo (
            id SERIAL PRIMARY KEY,
            fecha_hora TIMESTAMP,
            no_serie VARCHAR(100) NOT NULL,
            tipo_movimiento VARCHAR(40),
            posicion_anterior VARCHAR(100),
            posicion_nueva VARCHAR(100),
            ubicacion_anterior VARCHAR(150),
            ubicacion_nueva VARCHAR(150),
            motivo TEXT,
            realizado_por VARCHAR(100)
        );
        """
    ]

    for query in tablas:
        with engine.begin() as conn:
            conn.execute(text(query))

    # Migraciones ligeras para bases creadas con versiones anteriores
    columnas_extra = [
        # Hora real de cierre del evento (para calcular horas fuera de servicio / bloqueo)
        "ALTER TABLE registro_eventos ADD COLUMN IF NOT EXISTS fecha_cierre TIMESTAMP;",
        # Tablas creadas con versiones viejas pueden no tener 'id'. SERIAL lo rellena en las filas existentes.
        "ALTER TABLE catalogo_equipos ADD COLUMN IF NOT EXISTS id SERIAL;",
        "ALTER TABLE catalogo_equipos ADD COLUMN IF NOT EXISTS ubicacion VARCHAR(150);",
        "ALTER TABLE catalogo_equipos ADD COLUMN IF NOT EXISTS marca_modelo VARCHAR(100);",
        "ALTER TABLE catalogo_equipos ADD COLUMN IF NOT EXISTS potencia_hp FLOAT;",
        "ALTER TABLE catalogo_equipos ADD COLUMN IF NOT EXISTS voltaje_nom FLOAT;",
        "ALTER TABLE catalogo_equipos ADD COLUMN IF NOT EXISTS corriente_nom FLOAT;",
        "ALTER TABLE catalogo_equipos ADD COLUMN IF NOT EXISTS rpm INT;",
        "ALTER TABLE catalogo_equipos ADD COLUMN IF NOT EXISTS factor_servicio FLOAT;",
        "ALTER TABLE catalogo_equipos ADD COLUMN IF NOT EXISTS breaker_amp FLOAT;",
        "ALTER TABLE catalogo_equipos ADD COLUMN IF NOT EXISTS overload_setting FLOAT;",
        "ALTER TABLE catalogo_equipos ADD COLUMN IF NOT EXISTS calibre_cable VARCHAR(50);",
        "ALTER TABLE catalogo_equipos ADD COLUMN IF NOT EXISTS material_conductor VARCHAR(50);",
        "ALTER TABLE catalogo_equipos ADD COLUMN IF NOT EXISTS conductores_por_fase INT DEFAULT 1;",
        "ALTER TABLE catalogo_equipos ADD COLUMN IF NOT EXISTS distancia_m FLOAT;",
        "ALTER TABLE catalogo_equipos ADD COLUMN IF NOT EXISTS estatus VARCHAR(30) DEFAULT 'Operativo';",
        "ALTER TABLE catalogo_equipos ADD COLUMN IF NOT EXISTS observaciones TEXT;",
        "ALTER TABLE inspecciones_bombas ADD COLUMN IF NOT EXISTS factor_carga FLOAT DEFAULT 0.0;",
        "ALTER TABLE usuarios ALTER COLUMN password_hash TYPE VARCHAR(255);",
        "ALTER TABLE usuarios ADD COLUMN IF NOT EXISTS intentos_fallidos INT DEFAULT 0;",
        "ALTER TABLE usuarios ADD COLUMN IF NOT EXISTS bloqueado_hasta TIMESTAMP WITHOUT TIME ZONE DEFAULT NULL;",
        "ALTER TABLE usuarios ADD COLUMN IF NOT EXISTS activo BOOLEAN DEFAULT TRUE;",
        "ALTER TABLE catalogo_equipos ADD COLUMN IF NOT EXISTS frame VARCHAR(50);",
        "ALTER TABLE catalogo_equipos ADD COLUMN IF NOT EXISTS balero_superior VARCHAR(50);",
        "ALTER TABLE catalogo_equipos ADD COLUMN IF NOT EXISTS balero_inferior VARCHAR(50);",
        "ALTER TABLE inspecciones_termograficas ADD COLUMN IF NOT EXISTS tecnico VARCHAR(100);",
        "ALTER TABLE inspecciones_termograficas ADD COLUMN IF NOT EXISTS observaciones TEXT;",
        "ALTER TABLE inspecciones_termograficas ADD COLUMN IF NOT EXISTS delta_hotspot NUMERIC(5, 2);",
        "ALTER TABLE inspecciones_termograficas ADD COLUMN IF NOT EXISTS desbalance_max NUMERIC(5, 2);",
        "ALTER TABLE inspecciones_termograficas ADD COLUMN IF NOT EXISTS etiquetas VARCHAR(200);",
        "ALTER TABLE inspecciones_termograficas ADD COLUMN IF NOT EXISTS temp_ambiente NUMERIC(5, 2);",
        "ALTER TABLE inspecciones_termograficas ADD COLUMN IF NOT EXISTS emisividad NUMERIC(3, 2);",
        "ALTER TABLE inspecciones_termograficas ADD COLUMN IF NOT EXISTS delta_ambiente NUMERIC(5, 2);",
    ]
    for col_query in columnas_extra:
        try:
            with engine.begin() as conn:
                conn.execute(text(col_query))
        except Exception as err:
            logger.warning(f"Migración omitida ({col_query[:60]}...): {err}")

    # Verificación: sin 'id' en el catálogo no se puede editar por llave primaria
    with engine.connect() as conn:
        tiene_id = conn.execute(text(
            "SELECT COUNT(*) FROM information_schema.columns "
            "WHERE table_name = 'catalogo_equipos' AND column_name = 'id';"
        )).scalar()
    if not tiene_id:
        raise RuntimeError(
            "La tabla catalogo_equipos no tiene la columna 'id' y no se pudo crear automáticamente. "
            "Ejecuta en Neon: ALTER TABLE catalogo_equipos ADD COLUMN id SERIAL;"
        )

    # Índices para consultas por equipo / fecha
    indices = [
        "CREATE INDEX IF NOT EXISTS idx_insp_equipo_fecha ON inspecciones_bombas (equipo, fecha);",
        "CREATE INDEX IF NOT EXISTS idx_eventos_equipo_estatus ON registro_eventos (equipo, estatus);",
        "CREATE INDEX IF NOT EXISTS idx_termo_equipo_fecha ON inspecciones_termograficas (equipo_id, fecha_inspeccion);",
        "CREATE INDEX IF NOT EXISTS idx_aisla_equipo_fecha ON pruebas_aislamiento (equipo, fecha_hora);",
        "CREATE INDEX IF NOT EXISTS idx_mov_serie_fecha ON movimientos_equipo (no_serie, fecha_hora);",
        # 'id' como identificador único de fila (la llave primaria vieja es codigo_equipo)
        "CREATE UNIQUE INDEX IF NOT EXISTS uq_catalogo_id ON catalogo_equipos (id);",
        # El S/N no puede repetirse entre motores (los vacíos se permiten mientras se capturan)
        "CREATE UNIQUE INDEX IF NOT EXISTS uq_catalogo_no_serie ON catalogo_equipos (UPPER(TRIM(no_serie))) "
        "WHERE no_serie IS NOT NULL AND TRIM(no_serie) <> '';",
    ]
    for idx_query in indices:
        try:
            with engine.begin() as conn:
                conn.execute(text(idx_query))
        except Exception as err:
            logger.warning(f"Índice omitido: {err}")

    # Usuario administrador inicial (solo si no existe ningún usuario)
    with engine.begin() as conn:
        total_usuarios = conn.execute(text("SELECT COUNT(*) FROM usuarios;")).scalar()
        if total_usuarios == 0:
            admin_pass = st.secrets.get("admin", {}).get("initial_password")
            if not admin_pass or len(str(admin_pass)) < 8:
                # La excepción evita que se cachee un arranque incompleto
                raise RuntimeError(
                    "No hay usuarios en la BD y falta [admin] initial_password "
                    "(mínimo 8 caracteres) en los secretos de Streamlit."
                )
            conn.execute(
                text("INSERT INTO usuarios (username, password_hash, nombre, rol) VALUES (:u, :p, :n, :r);"),
                {"u": "admin", "p": hash_password(str(admin_pass)), "n": "Administrador Principal", "r": "admin"}
            )
    return True


try:
    inicializar_bd()
except Exception as e:
    logger.error(f"Error inicializando la base de datos: {e}")
    st.error(f"Error inicializando la base de datos: {e}")
    st.stop()


# ---------------------------------------------------------
# CONTROL Y FUNCIONES DE SESIÓN
# ---------------------------------------------------------
if "sesion_valida" not in st.session_state:
    st.session_state["sesion_valida"] = False
    st.session_state["usuario_actual"] = None
    st.session_state["username_actual"] = None
    st.session_state["rol_actual"] = None


def logout():
    for key in ["sesion_valida", "usuario_actual", "username_actual", "rol_actual"]:
        st.session_state[key] = None
    st.session_state["sesion_valida"] = False
    st.rerun()


def es_admin() -> bool:
    return st.session_state.get("sesion_valida", False) and st.session_state.get("rol_actual") == "admin"


def login(usuario: str, password: str):
    try:
        with engine.begin() as conn:
            q_user = text("""
                SELECT username, password_hash, nombre, rol, intentos_fallidos, bloqueado_hasta, activo
                FROM usuarios
                WHERE username = :u;
            """)
            result = conn.execute(q_user, {"u": usuario}).fetchone()

            if not result:
                check_password(password, get_dummy_hash())
                return False, "❌ Usuario o contraseña incorrectos."

            username, pass_hash, nombre, rol, intentos, bloqueado_hasta, activo = result
            intentos = intentos or 0

            if activo is not None and not activo:
                check_password(password, get_dummy_hash())
                return False, "❌ Usuario o contraseña incorrectos."

            if bloqueado_hasta and ahora() < bloqueado_hasta:
                tiempo_restante = int((bloqueado_hasta - ahora()).total_seconds() / 60) + 1
                return False, f"🚫 Cuenta bloqueada por seguridad. Reintenta en {tiempo_restante} min."

            if check_password(password, pass_hash):
                conn.execute(
                    text("UPDATE usuarios SET intentos_fallidos = 0, bloqueado_hasta = NULL WHERE username = :u;"),
                    {"u": usuario}
                )
                st.session_state["sesion_valida"] = True
                st.session_state["username_actual"] = username
                st.session_state["usuario_actual"] = nombre
                st.session_state["rol_actual"] = rol
                return True, "¡Bienvenido al sistema!"

            nuevos_intentos = intentos + 1
            if nuevos_intentos >= MAX_INTENTOS:
                bloqueo = ahora() + timedelta(minutes=TIEMPO_BLOQUEO_MINUTOS)
                conn.execute(
                    text("UPDATE usuarios SET intentos_fallidos = :i, bloqueado_hasta = :b WHERE username = :u;"),
                    {"i": nuevos_intentos, "b": bloqueo, "u": usuario}
                )
                return False, f"🚫 Límite de {MAX_INTENTOS} intentos superado. Cuenta bloqueada por {TIEMPO_BLOQUEO_MINUTOS} minutos."

            conn.execute(
                text("UPDATE usuarios SET intentos_fallidos = :i WHERE username = :u;"),
                {"i": nuevos_intentos, "u": usuario}
            )
            intentos_restantes = MAX_INTENTOS - nuevos_intentos
            return False, f"❌ Usuario o contraseña incorrectos. Te quedan {intentos_restantes} intento(s)."

    except Exception as err:
        logger.error(f"Error de autenticación: {err}")
        return False, "⚠️ Error de conexión con el servicio de autenticación."


# ---------------------------------------------------------
# PANTALLA DE LOGIN
# ---------------------------------------------------------
if not st.session_state["sesion_valida"]:
    st.markdown("""
        <style>
        header {visibility: hidden;}
        footer {visibility: hidden;}
        .stApp {
            background: radial-gradient(circle at 15% 30%, #a2c4e3 0%, transparent 40%),
                        radial-gradient(circle at 85% 70%, #92b6db 0%, transparent 45%),
                        radial-gradient(circle at 50% 50%, #dbe7f3 0%, transparent 60%),
                        linear-gradient(135deg, #e4ecf5 0%, #cbdcf0 100%);
            background-attachment: fixed;
        }
        [data-testid="stVerticalBlockBorderWrapper"] {
            background: rgba(255, 255, 255, 0.45) !important;
            backdrop-filter: blur(16px) saturate(180%) !important;
            -webkit-backdrop-filter: blur(16px) saturate(180%) !important;
            border-radius: 24px !important;
            border: 1px solid rgba(255, 255, 255, 0.6) !important;
            box-shadow: 0 20px 40px rgba(0, 0, 0, 0.08),
                        inset 0 1px 2px rgba(255, 255, 255, 0.8) !important;
            padding: 35px 30px !important;
        }
        .stTextInput > div > div {
            background-color: rgba(255, 255, 255, 0.5) !important;
            border: 1px solid rgba(200, 215, 230, 0.7) !important;
            border-radius: 12px !important;
            color: #1e293b !important;
        }
        .stButton > button {
            background: linear-gradient(135deg, #475569 0%, #1e293b 100%) !important;
            color: white !important;
            border: none !important;
            border-radius: 14px !important;
            padding: 12px 24px !important;
            font-weight: 600 !important;
            letter-spacing: 1px !important;
            box-shadow: 0 4px 12px rgba(30, 41, 59, 0.2) !important;
            transition: all 0.3s ease !important;
        }
        .stButton > button:hover {
            transform: translateY(-2px) !important;
            box-shadow: 0 6px 15px rgba(30, 41, 59, 0.3) !important;
        }
        .app-title {
            text-align: center; color: #1e293b; font-size: 1.8rem; font-weight: 800; letter-spacing: -0.5px; margin-bottom: 2px;
        }
        .app-subtitle {
            text-align: center; color: #475569; font-size: 0.85rem; font-weight: 500; margin-bottom: 25px; letter-spacing: 0.5px;
        }
        .login-badge {
            text-align: center; font-size: 0.75rem; color: #64748b; font-weight: 600; text-transform: uppercase; letter-spacing: 1.5px; margin-bottom: 15px;
        }
        .footer-tag { text-align: center; font-size: 0.7rem; color: #64748b; margin-top: 15px; }
        </style>
    """, unsafe_allow_html=True)

    st.markdown("<br><br>", unsafe_allow_html=True)
    col_l1, col_l2, col_l3 = st.columns([1, 1.2, 1])

    with col_l2:
        with st.container(border=True):
            st.markdown("<div class='app-title'>🌊 HYDRO-MOTOR</div>", unsafe_allow_html=True)
            st.markdown("<div class='app-subtitle'>Mantenimiento Preventivo & Diagnóstico</div>", unsafe_allow_html=True)
            st.markdown("<div class='login-badge'>— Iniciar Sesión —</div>", unsafe_allow_html=True)

            with st.form("form_login", clear_on_submit=False):
                usr_input = st.text_input("👤 Usuario", placeholder="Ej. operador1")
                pass_input = st.text_input("🔒 Contraseña", type="password", placeholder="••••••••")
                st.markdown("<br>", unsafe_allow_html=True)
                btn_login = st.form_submit_button("INGRESAR AL SISTEMA", use_container_width=True)

                if btn_login:
                    if not usr_input.strip() or not pass_input.strip():
                        st.warning("⚠️ Por favor ingresa usuario y contraseña.")
                    else:
                        exito, mensaje = login(usr_input.strip(), pass_input)
                        if exito:
                            st.rerun()
                        else:
                            st.error(mensaje)

            st.markdown("<div class='footer-tag'>v2.1 • Neon PostgreSQL Active 🟢</div>", unsafe_allow_html=True)

    st.stop()


# ---------------------------------------------------------
# BARRA LATERAL (MENÚ PRINCIPAL)
# ---------------------------------------------------------
opciones_menu = [
    "Dashboard & KPIs",
    "Catálogo de Equipos",
    "Nueva Inspección Eléctrica",
    "🔥 Inspección Termográfica (FLIR)",
    "Registro de Eventos",
    "Historial de Mediciones",
    "Pruebas de Aislamiento",
    "Mi Perfil"
]

if st.session_state.get("rol_actual") == "admin":
    opciones_menu.append("Gestión de Usuarios")

opcion = st.sidebar.radio("Menú Principal", opciones_menu)

st.sidebar.markdown("---")
st.sidebar.markdown(f"👤 **{st.session_state.get('usuario_actual', 'Usuario')}**")
st.sidebar.caption(f"Rol: **{str(st.session_state.get('rol_actual', '')).upper()}**")

if st.sidebar.button("🚪 Cerrar Sesión", use_container_width=True, key="btn_logout_unico"):
    logout()

mostrar_flash()


# ---------------------------------------------------------
# LÓGICA DE EVALUACIÓN (funciones puras, fáciles de probar)
# ---------------------------------------------------------
def calcular_desbalance(v1: float, v2: float, v3: float) -> float:
    promedio = (v1 + v2 + v3) / 3.0
    if promedio == 0:
        return 0.0
    max_desviacion = max(abs(v1 - promedio), abs(v2 - promedio), abs(v3 - promedio))
    return round((max_desviacion / promedio) * 100, 2)


def limite_critico_fc(fs) -> float:
    """Límite crítico de factor de carga: factor de servicio del motor, o 115% si no hay dato."""
    fs = _f(fs, 0.0)
    return round(fs * 100.0, 2) if fs > 0 else UMBRALES["fc_crit_default"]


def evaluar_estado_electrico(desb_v_ff, desb_v_fn, desb_i, factor_carga, fs=None):
    """Devuelve (estado, motivos). Se usa al insertar y al editar una inspección."""
    criticos, advertencias = [], []

    def revisar(valor, lim_adv, lim_crit, nombre, unidad):
        if valor is None or pd.isna(valor):
            return
        if valor > lim_crit:
            criticos.append(f"{nombre} {valor:.2f}{unidad}")
        elif valor > lim_adv:
            advertencias.append(f"{nombre} {valor:.2f}{unidad}")

    revisar(desb_v_ff, UMBRALES["desb_v_adv"], UMBRALES["desb_v_crit"], "Desbalance V (F-F)", "%")
    revisar(desb_v_fn, UMBRALES["desb_v_adv"], UMBRALES["desb_v_crit"], "Desbalance V (F-N)", "%")
    revisar(desb_i, UMBRALES["desb_i_adv"], UMBRALES["desb_i_crit"], "Desbalance I", "%")
    revisar(factor_carga, UMBRALES["fc_adv"], limite_critico_fc(fs), "Factor de carga", "%")

    if criticos:
        return "Crítico", criticos + advertencias
    if advertencias:
        return "Advertencia", advertencias
    return "Normal", []


def evaluar_termografia(t1, t2, t3, es_motor: bool):
    """Devuelve (hot_spot, desbalance_max, delta_vs_media, estado).
    En el motor las 3 lecturas son puntos distintos (balero sup/inf, carcasa), así que
    solo se evalúa la temperatura absoluta. En el ITM se compara además la diferencia entre fases."""
    hot = max(t1, t2, t3)
    spread = hot - min(t1, t2, t3)
    delta_media = hot - ((t1 + t2 + t3) / 3.0)

    crit = hot >= UMBRALES["termo_hot_crit"]
    adv = hot >= UMBRALES["termo_hot_adv"]
    if not es_motor:
        crit = crit or spread >= UMBRALES["termo_spread_crit"]
        adv = adv or spread >= UMBRALES["termo_spread_adv"]

    estado = "CRITICO" if crit else ("ADVERTENCIA" if adv else "NORMAL")
    return hot, spread, delta_media, estado


def diagnostico_aislamiento(r40, r_1min, pi_val):
    """Diagnóstico con R40 y Índice de Polarización (IEEE Std 43)."""
    pi_aplica = pi_val is not None and r_1min < UMBRALES["aisl_pi_ignorar_si_r1min_mayor"]
    if r40 < UMBRALES["aisl_r40_crit"] or (pi_aplica and pi_val < UMBRALES["aisl_pi_crit"]):
        return "CRÍTICO"
    if r40 < UMBRALES["aisl_r40_alerta"] or (pi_aplica and pi_val < UMBRALES["aisl_pi_min"]):
        return "ALERTA"
    if r40 < UMBRALES["aisl_r40_excelente"]:
        return "ACEPTABLE"
    return "EXCELENTE"


def formatear_duracion(td) -> str:
    """Duración legible (ej. '5 h 30 min' o '2 d 4 h')."""
    if td is None or pd.isna(td):
        return "—"
    minutos = int(td.total_seconds() // 60)
    if minutos < 0:
        return "—"
    dias, resto = divmod(minutos, 1440)
    horas, mins = divmod(resto, 60)
    if dias:
        return f"{dias} d {horas} h"
    if horas:
        return f"{horas} h {mins} min"
    return f"{mins} min"


def duracion_evento(fecha_hora, fecha_cierre):
    """Tiempo entre el inicio y el cierre del evento; None si no hay cierre con hora o es incoherente."""
    if pd.isna(fecha_hora) or pd.isna(fecha_cierre):
        return None
    td = pd.to_datetime(fecha_cierre) - pd.to_datetime(fecha_hora)
    return td if td.total_seconds() >= 0 else None


def clasificar_equipo(row, ids_criticos: set, ids_con_evento: set, ids_bloqueo: frozenset = frozenset()) -> str:
    """Semáforo de un equipo. El estatus del catálogo es manual; las alertas se derivan de los eventos abiertos
    (los bloqueos por mantenimiento programado se muestran aparte y no cuentan como alerta)."""
    est_cat = str(row.get("estatus", "") or "").lower().strip()
    serial = _s(row.get("no_serie")).strip()
    codigo = _s(row.get("codigo_equipo")).strip()

    if "baja" in est_cat:
        return "fuera"
    # Bloqueo programado vigente (sin una falla abierta): se muestra como bloqueado aunque el catálogo
    # diga "Fuera de servicio" o "Standby", para no confundirlo con un equipo dañado
    if serial and serial in ids_bloqueo and serial not in ids_con_evento:
        return "bloqueo"
    if "fuera" in est_cat or "paro" in est_cat:
        return "fuera"
    if "standby" in est_cat or "reserva" in est_cat:
        return "standby"
    # Los eventos pertenecen al motor (S/N), nunca a la posición donde esté instalado
    if serial and serial in ids_criticos:
        return "critico"
    if serial and serial in ids_con_evento:
        return "alerta"
    if serial and serial in ids_bloqueo:
        return "bloqueo"
    if "mantenimiento" in est_cat:
        return "mantenimiento"
    return "ok"


# ---------------------------------------------------------
# CONSULTAS
# ---------------------------------------------------------
@st.cache_data(ttl=300)
def obtener_datos():
    """Inspecciones eléctricas cruzadas con el catálogo.
    Se liga primero por número de serie. Las lecturas antiguas, capturadas con el nombre de la posición
    (ej. 'M-16') en lugar del S/N, se ligan por el nombre de la posición SOLO como respaldo
    (el nombre de posición es único en el catálogo, así que no se duplican filas)."""
    query = """
    SELECT
        i.*,
        COALESCE(c.corriente_nom, c2.corriente_nom) AS corriente_nominal_cat,
        COALESCE(c.voltaje_nom, c2.voltaje_nom) AS voltaje_nominal_cat,
        COALESCE(c.factor_servicio, c2.factor_servicio) AS fs_cat,
        COALESCE(c.codigo_equipo, c2.codigo_equipo, i.equipo) AS posicion_actual,
        COALESCE(c.ubicacion, c2.ubicacion, 'N/A') AS area_actual,
        (c.id IS NULL AND c2.id IS NOT NULL) AS ligado_por_posicion
    FROM inspecciones_bombas i
    LEFT JOIN catalogo_equipos c ON TRIM(i.equipo) = TRIM(c.no_serie)
    LEFT JOIN catalogo_equipos c2 ON c.id IS NULL AND TRIM(i.equipo) = TRIM(c2.codigo_equipo)
    ORDER BY i.fecha DESC, i.id DESC;
    """
    df = pd.read_sql_query(query, engine)

    if not df.empty:
        df["equipo"] = df["equipo"].astype(str).str.strip()
        df["i_promedio"] = (df["i_a"] + df["i_b"] + df["i_c"]) / 3.0
        df["v_promedio"] = (df["v_ab"] + df["v_bc"] + df["v_ca"]) / 3.0

        # Sin FLA en el catálogo => factor de carga vacío (no se inventa un valor)
        fla = pd.to_numeric(df["corriente_nominal_cat"], errors="coerce")
        fla = fla.where(fla > 0)
        df["factor_carga"] = ((df["i_promedio"] / fla) * 100).round(2)

        i_matrix = df[["i_a", "i_b", "i_c"]].values
        i_prom = df["i_promedio"].values
        i_prom_safe = np.where(i_prom == 0, np.nan, i_prom)
        max_dev_i = np.max(np.abs(i_matrix - i_prom[:, np.newaxis]), axis=1)
        df["desbalance_i"] = np.nan_to_num((max_dev_i / i_prom_safe) * 100).round(2)
        df["potencia_kw"] = ((np.sqrt(3) * df["v_promedio"] * df["i_promedio"] * 0.85 * 0.90) / 1000.0).round(2)

    return df


@st.cache_data(ttl=300)
def obtener_termografias():
    try:
        query = text("SELECT * FROM inspecciones_termograficas ORDER BY fecha_inspeccion DESC, id DESC;")
        with engine.connect() as conn:
            return pd.read_sql(query, conn)
    except Exception as e:
        st.warning(f"No se pudieron cargar inspecciones termográficas: {e}")
        return pd.DataFrame()


@st.cache_data(ttl=300)
def obtener_eventos():
    query = "SELECT * FROM registro_eventos ORDER BY fecha_hora DESC, id DESC;"
    return pd.read_sql_query(query, engine)


@st.cache_data(ttl=60)
def obtener_eventos_activos():
    query = text("SELECT id, equipo, severidad, tipo_evento, fecha_hora, estatus FROM registro_eventos WHERE estatus IN ('Abierto', 'En Revisión');")
    with engine.connect() as conn:
        return pd.read_sql(query, conn)


@st.cache_data(ttl=300)
def obtener_equipos():
    query = "SELECT * FROM catalogo_equipos ORDER BY codigo_equipo ASC;"
    df = pd.read_sql_query(query, engine)
    if not df.empty:
        # Un motor sin S/N queda con texto vacío (nunca "None"/"nan")
        df["no_serie"] = df["no_serie"].fillna("").astype(str).str.strip()
    return df


@st.cache_data(ttl=300)
def obtener_pruebas_aislamiento():
    try:
        query = text("SELECT * FROM pruebas_aislamiento ORDER BY fecha_hora DESC;")
        with engine.connect() as conn:
            return pd.read_sql_query(query, conn)
    except Exception as e:
        st.error(f"Error al cargar historial de aislamiento: {e}")
        return pd.DataFrame()


def params_equipo(df_cat, no_serie):
    """Devuelve (FLA, factor de servicio, voltaje nominal) del catálogo; None si no hay dato."""
    if df_cat is None or df_cat.empty or not no_serie:
        return None, None, None
    fila = df_cat[df_cat["no_serie"].astype(str).str.strip() == str(no_serie).strip()]
    if fila.empty:
        return None, None, None
    r = fila.iloc[0]

    def _pos(v):
        v = _f(v, 0.0)
        return v if v > 0 else None

    return _pos(r.get("corriente_nom")), _pos(r.get("factor_servicio")), _pos(r.get("voltaje_nom"))


def contar_historial(conn, no_serie: str) -> int:
    """Cuenta registros históricos ligados a un número de serie."""
    total = 0
    consultas = [
        "SELECT COUNT(*) FROM inspecciones_bombas WHERE TRIM(equipo) = TRIM(:s)",
        "SELECT COUNT(*) FROM registro_eventos WHERE TRIM(equipo) = TRIM(:s)",
        "SELECT COUNT(*) FROM inspecciones_termograficas WHERE TRIM(equipo_id) = TRIM(:s)",
        "SELECT COUNT(*) FROM pruebas_aislamiento WHERE TRIM(equipo) = TRIM(:s)",
    ]
    for q in consultas:
        total += conn.execute(text(q), {"s": no_serie}).scalar() or 0
    return int(total)


@st.cache_data(ttl=300)
def obtener_movimientos():
    """Bitácora de altas, reubicaciones, reemplazos y bajas (ordenada de la más antigua a la más reciente)."""
    try:
        with engine.connect() as conn:
            return pd.read_sql(text("SELECT * FROM movimientos_equipo ORDER BY fecha_hora ASC, id ASC;"), conn)
    except Exception as e:
        logger.warning(f"No se pudieron cargar los movimientos: {e}")
        return pd.DataFrame()


def registrar_movimiento(conn, no_serie, tipo, pos_ant, pos_nueva, ubic_ant, ubic_nueva, motivo="", fecha_hora=None):
    """Registra un movimiento del motor (se llama dentro de la misma transacción que el cambio)."""
    conn.execute(
        text("""
            INSERT INTO movimientos_equipo
            (fecha_hora, no_serie, tipo_movimiento, posicion_anterior, posicion_nueva, ubicacion_anterior, ubicacion_nueva, motivo, realizado_por)
            VALUES (:fh, :sn, :tipo, :pa, :pn, :ua, :un, :mot, :rep);
        """),
        {
            "fh": fecha_hora or ahora(), "sn": str(no_serie).strip(), "tipo": tipo,
            "pa": pos_ant or None, "pn": pos_nueva or None,
            "ua": ubic_ant or None, "un": ubic_nueva or None,
            "mot": motivo or None, "rep": st.session_state.get("usuario_actual", "Sistema"),
        }
    )


def posicion_en_fecha(df_mov, no_serie, fecha, actual, fin_de_dia=False):
    """Posición (nombre) que tenía el motor en una fecha, según la bitácora de movimientos.
    Si el motor no tiene movimientos registrados, devuelve la posición actual."""
    if df_mov is None or df_mov.empty:
        return actual
    movs = df_mov[df_mov["no_serie"].astype(str).str.strip() == str(no_serie).strip()]
    if movs.empty:
        return actual
    fecha = pd.to_datetime(fecha)
    if fin_de_dia:
        fecha = fecha + timedelta(days=1) - timedelta(seconds=1)
    previos = movs[pd.to_datetime(movs["fecha_hora"]) <= fecha]
    previos = previos[previos["posicion_nueva"].notna()]
    if not previos.empty:
        return str(previos.iloc[-1]["posicion_nueva"])
    anterior = movs.iloc[0]["posicion_anterior"]
    return str(anterior) if pd.notna(anterior) and str(anterior).strip() else actual


# ---------------------------------------------------------
# FUNCIONES AUXILIARES DE UI
# ---------------------------------------------------------
def equipos_seleccionables(df_cat: pd.DataFrame) -> pd.DataFrame:
    """Equipos que se pueden medir/inspeccionar (todos menos los dados de baja)."""
    if df_cat.empty or "estatus" not in df_cat.columns:
        return df_cat.copy()
    df_ok = df_cat[~df_cat["estatus"].fillna("").str.lower().str.contains("baja")]
    # La trazabilidad es por S/N: un motor sin S/N no se puede inspeccionar hasta asignárselo
    df_ok = df_ok[df_ok["no_serie"].fillna("").astype(str).str.strip() != ""]
    return df_ok.copy()


def selector_equipo_por_serie(df_equipos_cat, key_widget="sel_eq_general"):
    """Crea una etiqueta limpia (Posición + S/N) pero retorna el número de serie único."""
    if df_equipos_cat.empty:
        return None, None

    df_copy = df_equipos_cat.copy()
    df_copy["label_display"] = (
        df_copy["codigo_equipo"].astype(str).str.strip() +
        " — [S/N: " + df_copy["no_serie"].astype(str).str.strip() +
        "] (" + df_copy["ubicacion"].fillna("N/A").astype(str).str.strip() + ")"
    )

    opciones = df_copy["label_display"].tolist()
    seleccion = st.selectbox("Seleccionar Equipo / Motor *", opciones, key=key_widget)

    row_sel = df_copy[df_copy["label_display"] == seleccion].iloc[0]
    return str(row_sel["no_serie"]).strip(), str(row_sel["codigo_equipo"]).strip()


def generar_pdf_catalogo_general(df_equipos):
    buffer = BytesIO()
    doc = SimpleDocTemplate(
        buffer, pagesize=landscape(letter),
        rightMargin=20, leftMargin=20, topMargin=25, bottomMargin=25
    )
    story = []
    styles = getSampleStyleSheet()

    title_style = ParagraphStyle('TitleStyle', parent=styles['Heading1'], fontSize=16, textColor=colors.HexColor('#1E293B'), spaceAfter=4)
    subtitle_style = ParagraphStyle('SubTitleStyle', parent=styles['Normal'], fontSize=9, textColor=colors.HexColor('#64748B'), spaceAfter=15)
    cell_style = ParagraphStyle('CellStyle', parent=styles['Normal'], fontSize=7, leading=8)
    cell_header = ParagraphStyle('HeaderStyle', parent=styles['Normal'], fontSize=7.5, leading=9, fontName='Helvetica-Bold', textColor=colors.white)

    def celda(valor):
        return Paragraph(esc_xml(_s(valor)), cell_style)

    fecha_hoy = ahora().strftime("%d/%m/%Y %H:%M")
    # Sin emojis: la fuente Helvetica del PDF no los dibuja
    story.append(Paragraph("CATÁLOGO GENERAL DE EQUIPOS E INSTALACIONES ELÉCTRICAS", title_style))
    story.append(Paragraph(f"Fecha de reporte: {fecha_hoy} | Total de activos: {len(df_equipos)}", subtitle_style))

    headers = [Paragraph(h, cell_header) for h in
               ["Código", "S/N (Serie)", "Ubicación", "Marca / Modelo", "Frame", "HP", "FLA (A)", "Breaker", "Cable / Mat.", "Estatus"]]
    table_data = [headers]

    for _, row in df_equipos.iterrows():
        hilos = int(_f(row.get('conductores_por_fase'), 1) or 1)
        cal = _s(row.get('calibre_cable')).strip() or '-'
        mat = _s(row.get('material_conductor')).replace("Cobre (Cu)", "Cu").replace("Aluminio (Al)", "Al")
        cable_fmt = f"{hilos}x {cal} ({mat})" if cal != '-' else '-'

        table_data.append([
            celda(row.get('codigo_equipo')),
            celda(row.get('no_serie')),
            celda(_s(row.get('ubicacion')) or 'N/A'),
            celda(_s(row.get('marca_modelo')) or 'N/A'),
            celda(_s(row.get('frame')) or '-'),
            celda(f"{_f(row.get('potencia_hp')):g}"),
            celda(f"{_f(row.get('corriente_nom')):g} A"),
            celda(f"{_f(row.get('breaker_amp')):g} A"),
            celda(cable_fmt),
            celda(_s(row.get('estatus')) or 'Operativo'),
        ])

    col_widths = [60, 80, 100, 95, 45, 35, 45, 45, 90, 60]
    t = Table(table_data, colWidths=col_widths, repeatRows=1)
    t.setStyle(TableStyle([
        ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#1E293B')),
        ('ALIGN', (0, 0), (-1, -1), 'LEFT'),
        ('VALIGN', (0, 0), (-1, -1), 'MIDDLE'),
        ('GRID', (0, 0), (-1, -1), 0.5, colors.HexColor('#CBD5E1')),
        ('ROWBACKGROUNDS', (0, 1), (-1, -1), [colors.white, colors.HexColor('#F8FAFC')]),
        ('BOTTOMPADDING', (0, 0), (-1, -1), 4),
        ('TOPPADDING', (0, 0), (-1, -1), 4),
    ]))

    story.append(t)
    doc.build(story)
    buffer.seek(0)
    return buffer


def mapa_nombre_a_sn(df_cat) -> dict:
    """Nombre en mayúsculas (S/N o nombre de posición) -> S/N del catálogo.
    Permite ligar a un motor también los registros antiguos capturados con el nombre de la posición.
    Si un nombre es a la vez S/N de un motor y posición de otro, gana el S/N."""
    mapa = {}
    if df_cat is None or df_cat.empty:
        return mapa
    for _, r in df_cat.iterrows():
        sn, cod = _s(r.get("no_serie")).strip(), _s(r.get("codigo_equipo")).strip()
        if sn and cod:
            mapa[cod.upper()] = sn
    for _, r in df_cat.iterrows():
        sn = _s(r.get("no_serie")).strip()
        if sn:
            mapa[sn.upper()] = sn
    return mapa


def ultima_fecha_por_motor(df, col_nombre, col_fecha, mapa) -> dict:
    """S/N -> fecha más reciente de sus registros. Ignora nombres que no se pueden ligar a un motor del catálogo."""
    if df is None or df.empty or col_nombre not in df.columns or col_fecha not in df.columns:
        return {}
    d = df[[col_nombre, col_fecha]].copy()
    d["sn"] = d[col_nombre].astype(str).str.strip().str.upper().map(mapa)
    d[col_fecha] = pd.to_datetime(d[col_fecha], errors="coerce")
    d = d.dropna(subset=["sn", col_fecha])
    return {} if d.empty else d.groupby("sn")[col_fecha].max().to_dict()


def calcular_vencidos(df_cat, ultimas: dict, dias_limite: int, hoy_fecha, estatus_incluidos=("operativo",)) -> pd.DataFrame:
    """Motores con S/N cuyo último registro es más viejo que `dias_limite` o que nunca tienen registro."""
    columnas = ["S/N", "Posición", "Último registro", "Días sin registro"]
    filas = []
    if df_cat is not None and not df_cat.empty:
        for _, r in df_cat.iterrows():
            sn = _s(r.get("no_serie")).strip()
            est = _s(r.get("estatus")).strip().lower() or "operativo"
            if not sn or est not in estatus_incluidos:
                continue
            ult = ultimas.get(sn)
            if ult is None or pd.isna(ult):
                dias, ult_txt = None, "Sin registros"
            else:
                dias = (pd.Timestamp(hoy_fecha).normalize() - pd.Timestamp(ult).normalize()).days
                if dias <= dias_limite:
                    continue
                ult_txt = pd.Timestamp(ult).strftime("%d/%m/%Y")
            filas.append({"S/N": sn, "Posición": _s(r.get("codigo_equipo")).strip(),
                          "Último registro": ult_txt, "Días sin registro": dias})
    df = pd.DataFrame(filas, columns=columnas)
    return df.sort_values("Días sin registro", ascending=False, na_position="first").reset_index(drop=True)


@st.cache_data(ttl=300)
def obtener_nombres_historial():
    """Nombres con los que hay historial (inspecciones, eventos, termografías, aislamiento) y cuántos registros tiene cada uno."""
    tablas = [
        ("Inspecciones", "inspecciones_bombas", "equipo"),
        ("Eventos", "registro_eventos", "equipo"),
        ("Termografías", "inspecciones_termograficas", "equipo_id"),
        ("Aislamiento", "pruebas_aislamiento", "equipo"),
    ]
    partes = [
        f"SELECT TRIM({col}) AS nombre, '{etq}' AS tabla, COUNT(*) AS n FROM {tabla} "
        f"WHERE {col} IS NOT NULL AND TRIM({col}) <> '' GROUP BY TRIM({col})"
        for etq, tabla, col in tablas
    ]
    try:
        with engine.connect() as conn:
            return pd.read_sql(text(" UNION ALL ".join(partes)), conn)
    except Exception as e:
        logger.warning(f"No se pudieron consultar los nombres del historial: {e}")
        return pd.DataFrame(columns=["nombre", "tabla", "n"])


def buscar_equipos(df, texto):
    """Filtra el catálogo por texto (sin importar mayúsculas) en S/N, posición, ubicación, marca y modelo."""
    if df is None or df.empty or not str(texto or "").strip():
        return df
    t = str(texto).strip().upper()
    campos = [c for c in ("no_serie", "codigo_equipo", "ubicacion", "marca_modelo", "marca", "modelo") if c in df.columns]
    if not campos:
        return df
    mask = pd.Series(False, index=df.index)
    for c in campos:
        mask |= df[c].fillna("").astype(str).str.upper().str.contains(t, regex=False)
    return df[mask]


def filtrar_por_sn(df, col, sn):
    """Filas de un DataFrame cuyo campo `col` coincide con el S/N (vacío si no hay datos o falta la columna)."""
    if df is None or df.empty or col not in df.columns:
        return pd.DataFrame()
    return df[df[col].astype(str).str.strip() == str(sn).strip()].copy()


def ranking_reincidentes(df_ev, desde, incluir_bloqueos=False, sns=None):
    """Motores (S/N) con más eventos desde `desde`. Por defecto no cuenta los bloqueos programados (no son fallas)."""
    if df_ev is None or df_ev.empty:
        return pd.DataFrame()
    d = df_ev.copy()
    d["_f"] = pd.to_datetime(d["fecha_hora"], errors="coerce")
    d = d.dropna(subset=["_f"])
    d["equipo"] = d["equipo"].astype(str).str.strip()
    if desde is not None:
        d = d[d["_f"] >= pd.Timestamp(desde)]
    if not incluir_bloqueos:
        d = d[d["tipo_evento"] != TIPO_BLOQUEO]
    if sns is not None:
        d = d[d["equipo"].isin(sns)]
    if d.empty:
        return pd.DataFrame()
    res = d.groupby("equipo").agg(
        eventos=("id", "count"),
        abiertos=("estatus", lambda x: int(x.isin(["Abierto", "En Revisión"]).sum())),
        tipo_mas_frecuente=("tipo_evento", lambda x: x.value_counts().index[0]),
        ultimo=("_f", "max"),
    ).reset_index()
    return res.sort_values(["eventos", "ultimo"], ascending=[False, False]).reset_index(drop=True)


def resumen_mensual(df_ev, df_insp, df_termo, df_aisla, anio, mes, mapa, sns=None):
    """Cifras de un mes. `mapa` convierte nombre (S/N o posición) a S/N; `sns` limita a un conjunto de motores.
    Las horas solo incluyen eventos que INICIARON en el mes y ya tienen hora de cierre."""
    def en_mes(serie):
        f = pd.to_datetime(serie, errors="coerce")
        return (f.dt.year == anio) & (f.dt.month == mes)

    def solo_motores(d, col):
        if d is None or d.empty or col not in d.columns:
            return pd.DataFrame()
        d = d.copy()
        d["_sn"] = d[col].astype(str).str.strip().str.upper().map(mapa)
        if sns is not None:
            d = d[d["_sn"].isin(sns)]
        return d

    res = {"nuevos": 0, "bloqueos": 0, "cerrados": 0, "horas_falla": 0.0, "horas_bloqueo": 0.0,
           "insp": 0, "insp_criticas": 0, "termo": 0, "termo_criticas": 0, "aisla": 0, "aisla_criticas": 0,
           "df_eventos": pd.DataFrame()}

    ev = solo_motores(df_ev, "equipo")
    if not ev.empty:
        ini = ev[en_mes(ev["fecha_hora"])].copy()
        es_bloq = ini["tipo_evento"] == TIPO_BLOQUEO
        res["nuevos"] = int((~es_bloq).sum())
        res["bloqueos"] = int(es_bloq.sum())
        if "fecha_cierre" in ev.columns:
            res["cerrados"] = int(en_mes(ev["fecha_cierre"]).sum())
            durs = ini.apply(lambda r: duracion_evento(r["fecha_hora"], r.get("fecha_cierre")), axis=1)
            horas = durs.apply(lambda t: t.total_seconds() / 3600.0 if t is not None else 0.0)
            res["horas_falla"] = float(horas[~es_bloq].sum())
            res["horas_bloqueo"] = float(horas[es_bloq].sum())
        res["df_eventos"] = ini.sort_values("fecha_hora")

    i = solo_motores(df_insp, "equipo")
    if not i.empty:
        i = i[en_mes(i["fecha"])]
        res["insp"] = len(i)
        res["insp_criticas"] = int((i["estado"].astype(str).str.upper().str.startswith("CR")).sum())
    t = solo_motores(df_termo, "equipo_id")
    if not t.empty:
        t = t[en_mes(t["fecha_inspeccion"])]
        res["termo"] = len(t)
        res["termo_criticas"] = int((t["estado"].astype(str).str.upper().str.startswith("CR")).sum())
    a = solo_motores(df_aisla, "equipo")
    if not a.empty:
        a = a[en_mes(a["fecha_hora"])]
        res["aisla"] = len(a)
        res["aisla_criticas"] = int((a["diagnostico"].astype(str).str.upper().str.startswith("CR")).sum())
    return res


def recortar_por_fecha(df, col_fecha, desde):
    """Filas con fecha >= desde (si desde es None, todas), ordenadas de la más antigua a la más reciente."""
    if df is None or df.empty or col_fecha not in df.columns:
        return pd.DataFrame()
    d = df.copy()
    d["_f"] = pd.to_datetime(d[col_fecha], errors="coerce")
    d = d.dropna(subset=["_f"])
    if desde is not None:
        d = d[d["_f"] >= pd.Timestamp(desde)]
    return d.sort_values("_f")


def ajustar_eje_fecha(fig, df):
    """Eje X limpio: solo fechas (dd/mm/aaaa), sin horas ni fracciones de segundo.
    Con pocas fechas muestra una marca por cada una; con una sola lectura deja espacio a los lados."""
    fechas = sorted(pd.to_datetime(df["_f"]).dt.normalize().unique()) if not df.empty else []
    cfg = dict(type="date", tickformat="%d/%m/%Y", tickangle=0, showgrid=False)
    if fechas:
        if len(fechas) <= 8:
            cfg["tickvals"] = fechas
        if len(fechas) == 1:
            cfg["range"] = [fechas[0] - pd.Timedelta(days=3), fechas[0] + pd.Timedelta(days=3)]
    fig.update_xaxes(**cfg)
    fig.update_layout(
        legend=dict(orientation="h", yanchor="bottom", y=1.02, xanchor="right", x=1),
        margin=dict(l=10, r=10, t=70, b=30), hovermode="x unified",
    )
    return fig


def figura_tendencia(df, col_y, titulo, ytitulo, limites=(), color_serie=None, col_serie=None, rango=None):
    """Línea de tendencia (fecha en `_f`) con líneas horizontales de límite [(valor, color, texto), ...]."""
    d = df.dropna(subset=[col_y])
    fig = go.Figure()
    if col_serie and col_serie in d.columns:
        for nombre, g in d.groupby(col_serie):
            fig.add_trace(go.Scatter(x=g["_f"], y=g[col_y], mode="lines+markers", name=str(nombre)))
    else:
        fig.add_trace(go.Scatter(x=d["_f"], y=d[col_y], mode="lines+markers", name=ytitulo,
                                 line=dict(color=color_serie or "#0284c7")))
    for val, color, texto in limites:
        if val is not None and pd.notnull(val):
            fig.add_hline(y=float(val), line_dash="dash", line_color=color, annotation_text=texto)
    fig.update_layout(title=titulo, yaxis_title=ytitulo, xaxis_title=None, height=320, showlegend=bool(col_serie))
    if rango:  # escala vertical elegida por el usuario (mín, máx)
        fig.update_yaxes(range=list(rango))
    return ajustar_eje_fecha(fig, d)


def figura_fases(df, columnas, titulo, ytitulo, limites=(), rango=None):
    """Una línea por fase (columnas = {campo: nombre}) a lo largo del tiempo; fecha en `_f`."""
    fig = go.Figure()
    for col, nombre in columnas.items():
        if col in df.columns:
            d = df.dropna(subset=[col])
            if not d.empty:
                fig.add_trace(go.Scatter(x=d["_f"], y=d[col], mode="lines+markers", name=nombre))
    # Escala ajustada a los datos (no a los límites), para que las diferencias entre fases se aprecien
    vals = pd.concat([pd.to_numeric(df[c], errors="coerce") for c in columnas if c in df.columns]).dropna() if len(df) else pd.Series(dtype=float)
    if not vals.empty:
        lo, hi = float(vals.min()), float(vals.max())
        pad = max((hi - lo) * 0.25, abs(hi) * 0.01, 0.5)
        fig.update_yaxes(range=[lo - pad, hi + pad])
        fuera = []
        for val, color, texto in limites:
            if val is not None and pd.notnull(val) and float(val) > 0:
                if lo - pad <= float(val) <= hi + pad:
                    fig.add_hline(y=float(val), line_dash="dash", line_color=color, annotation_text=texto)
                else:
                    fuera.append(texto)
        if fuera:  # el límite existe pero está lejos: se indica en el título en lugar de aplastar la gráfica
            titulo = f"{titulo}  ({'; '.join(fuera)}, fuera de escala)"
    fig.update_layout(title=titulo, yaxis_title=ytitulo, xaxis_title=None, height=340)
    if rango:  # escala vertical elegida por el usuario (mín, máx); sustituye a la automática
        fig.update_yaxes(range=list(rango))
    return ajustar_eje_fecha(fig, df)


def variacion_ultima_lectura(serie):
    """(último valor, cambio contra la lectura anterior) de una serie ordenada; None si no hay datos."""
    v = pd.to_numeric(serie, errors="coerce").dropna()
    if v.empty:
        return None, None
    ult = float(v.iloc[-1])
    return ult, (ult - float(v.iloc[-2]) if len(v) > 1 else None)


def generar_pdf_hoja_vida(motor, df_mov, df_ev, df_insp, df_aisla, df_termo):
    """Hoja de vida de un motor (todo ligado a su S/N): placa, movimientos, eventos, inspecciones,
    pruebas de aislamiento y termografías. Devuelve un BytesIO con el PDF."""
    buffer = BytesIO()
    doc = SimpleDocTemplate(buffer, pagesize=letter, rightMargin=30, leftMargin=30, topMargin=30, bottomMargin=30)
    styles = getSampleStyleSheet()
    gris = colors.HexColor('#64748B')

    title_style = ParagraphStyle('HVTitle', parent=styles['Heading1'], fontSize=16, textColor=colors.HexColor('#1E293B'), spaceAfter=2)
    sub_style = ParagraphStyle('HVSub', parent=styles['Normal'], fontSize=8.5, textColor=gris, spaceAfter=6)
    h2 = ParagraphStyle('HVH2', parent=styles['Heading2'], fontSize=11, textColor=colors.HexColor('#1E293B'), spaceBefore=10, spaceAfter=4)
    note_style = ParagraphStyle('HVNote', parent=styles['Normal'], fontSize=7.5, textColor=gris, spaceBefore=2)
    cell = ParagraphStyle('HVCell', parent=styles['Normal'], fontSize=7.5, leading=9)
    head = ParagraphStyle('HVHead', parent=styles['Normal'], fontSize=7.5, leading=9, fontName='Helvetica-Bold', textColor=colors.white)
    lab = ParagraphStyle('HVLab', parent=styles['Normal'], fontSize=8, leading=10, fontName='Helvetica-Bold', textColor=colors.HexColor('#334155'))

    def P(v, estilo=cell):
        return Paragraph(esc_xml(_s(v)), estilo)

    def num(v, nd=1, suf=""):
        f = _f(v, None)
        return "-" if f is None else f"{f:.{nd}f}{suf}"

    def fch(v, fmt="%d/%m/%Y"):
        try:
            return "-" if pd.isna(v) else pd.to_datetime(v).strftime(fmt)
        except Exception:
            return "-"

    def corto(v, n=170):
        s = _s(v).replace("\n", " ").strip()
        return s if len(s) <= n else s[:n - 1] + "…"

    def tabla(encabezados, filas, anchos):
        data = [[Paragraph(esc_xml(h), head) for h in encabezados]] + filas
        t = Table(data, colWidths=anchos, repeatRows=1)
        t.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#1E293B')),
            ('VALIGN', (0, 0), (-1, -1), 'MIDDLE'),
            ('GRID', (0, 0), (-1, -1), 0.4, colors.HexColor('#CBD5E1')),
            ('ROWBACKGROUNDS', (0, 1), (-1, -1), [colors.white, colors.HexColor('#F8FAFC')]),
            ('TOPPADDING', (0, 0), (-1, -1), 3), ('BOTTOMPADDING', (0, 0), (-1, -1), 3),
        ]))
        return t

    sn = _s(motor.get("no_serie")).strip()
    story = [
        Paragraph(f"HOJA DE VIDA DEL MOTOR — S/N {esc_xml(sn)}", title_style),
        Paragraph(f"Posición actual: {esc_xml(_s(motor.get('codigo_equipo')))} · Generado: {ahora().strftime('%d/%m/%Y %H:%M')}", sub_style),
    ]

    # --- 1. Datos de placa e instalación ---
    story.append(Paragraph("1. Datos de placa e instalación", h2))
    cable = f"{int(_f(motor.get('conductores_por_fase'), 1) or 1)}x {_s(motor.get('calibre_cable')) or '-'} ({_s(motor.get('material_conductor')) or '-'})"
    pares = [
        ("Ubicación", _s(motor.get("ubicacion")) or "-"), ("Estatus", _s(motor.get("estatus")) or "-"),
        ("Marca / Modelo", _s(motor.get("marca_modelo")) or "-"), ("Armazón", _s(motor.get("frame")) or "-"),
        ("Potencia", f"{num(motor.get('potencia_hp'), 0)} HP"), ("Voltaje nominal", f"{num(motor.get('voltaje_nom'), 0)} V"),
        ("Corriente nominal (FLA)", f"{num(motor.get('corriente_nom'), 1)} A"), ("RPM", num(motor.get("rpm"), 0)),
        ("Factor de servicio", num(motor.get("factor_servicio"), 2)), ("ITM principal", f"{num(motor.get('breaker_amp'), 0)} A"),
        ("Balero superior", _s(motor.get("balero_superior")) or "-"), ("Balero inferior", _s(motor.get("balero_inferior")) or "-"),
        ("Ajuste de protección", f"{num(motor.get('overload_setting'), 0)} A"), ("Alimentación", cable),
        ("Distancia a CCM", f"{num(motor.get('distancia_m'), 0)} m"), ("Observaciones", corto(motor.get("observaciones"), 120) or "-"),
    ]
    filas_placa = []
    for i in range(0, len(pares), 2):
        a, b = pares[i], pares[i + 1]
        filas_placa.append([Paragraph(esc_xml(a[0]), lab), P(a[1]), Paragraph(esc_xml(b[0]), lab), P(b[1])])
    t_placa = Table(filas_placa, colWidths=[95, 175, 95, 175])
    t_placa.setStyle(TableStyle([
        ('GRID', (0, 0), (-1, -1), 0.4, colors.HexColor('#CBD5E1')),
        ('BACKGROUND', (0, 0), (0, -1), colors.HexColor('#F1F5F9')), ('BACKGROUND', (2, 0), (2, -1), colors.HexColor('#F1F5F9')),
        ('VALIGN', (0, 0), (-1, -1), 'MIDDLE'),
    ]))
    story.append(t_placa)

    # --- 2. Movimientos ---
    story.append(Paragraph("2. Movimientos (posiciones y reubicaciones)", h2))
    if df_mov is None or df_mov.empty:
        story.append(Paragraph("Sin movimientos registrados.", note_style))
    else:
        filas = [[P(fch(m["fecha_hora"], "%d/%m/%Y %H:%M")), P(m["tipo_movimiento"]), P(m["posicion_anterior"] or "-"),
                  P(m["posicion_nueva"] or "-"), P(corto(m["motivo"], 140))] for _, m in df_mov.sort_values("fecha_hora").iterrows()]
        story.append(tabla(["Fecha", "Movimiento", "De", "A", "Motivo"], filas, [75, 95, 65, 65, 252]))

    # --- 3. Eventos ---
    story.append(Paragraph("3. Eventos y bitácora", h2))
    if df_ev is None or df_ev.empty:
        story.append(Paragraph("Sin eventos registrados.", note_style))
    else:
        filas, horas_bloqueo, horas_falla = [], 0.0, 0.0
        for _, e in df_ev.sort_values("fecha_hora").iterrows():
            dur = duracion_evento(e["fecha_hora"], e.get("fecha_cierre"))
            if dur is not None:
                if e["tipo_evento"] == TIPO_BLOQUEO:
                    horas_bloqueo += dur.total_seconds() / 3600.0
                else:
                    horas_falla += dur.total_seconds() / 3600.0
            filas.append([P(fch(e["fecha_hora"], "%d/%m/%Y %H:%M")), P(e["tipo_evento"]), P(e["severidad"]), P(e["estatus"]),
                          P(formatear_duracion(dur) if dur is not None else "-"), P(corto(e["descripcion"]))])
        story.append(tabla(["Fecha", "Tipo", "Sev.", "Estatus", "Duración", "Descripción"], filas, [75, 100, 40, 50, 50, 237]))
        story.append(Paragraph(
            f"Total de eventos: {len(df_ev)} · Horas por falla/otros (eventos cerrados con hora): {horas_falla:.1f} · "
            f"Horas de bloqueo programado: {horas_bloqueo:.1f}", note_style))

    # --- 4. Inspecciones eléctricas ---
    story.append(Paragraph("4. Inspecciones eléctricas (últimas 15)", h2))
    if df_insp is None or df_insp.empty:
        story.append(Paragraph("Sin inspecciones registradas.", note_style))
    else:
        recientes = df_insp.sort_values(["fecha", "id"], ascending=False).head(15)
        filas = [[P(fch(r["fecha"])), P(num(r.get("i_promedio"), 1)), P(num(r.get("desbalance_i"), 2, " %")),
                  P(num(r.get("factor_carga"), 1, " %")), P(r.get("estado")),
                  P(corto(r.get("observaciones"), 80))] for _, r in recientes.iterrows()]
        story.append(tabla(["Fecha", "I prom (A)", "Desb. I", "F. carga", "Estado", "Observaciones"], filas, [60, 60, 60, 60, 65, 247]))
        story.append(Paragraph(f"Total de inspecciones ligadas a este S/N: {len(df_insp)}", note_style))

    # --- 5. Aislamiento ---
    story.append(Paragraph("5. Pruebas de aislamiento (últimas 10)", h2))
    if df_aisla is None or df_aisla.empty:
        story.append(Paragraph("Sin pruebas registradas.", note_style))
    else:
        rec = df_aisla.sort_values("fecha_hora", ascending=False).head(10)
        filas = [[P(fch(r["fecha_hora"])), P(num(r.get("voltaje_prueba_v"), 0)), P(num(r.get("temp_devanado_c"), 1)),
                  P(num(r.get("r_1min_mohm"), 1)), P(num(r.get("r_40c_mohm"), 1)), P(num(r.get("pi"), 2)),
                  P(num(r.get("dar"), 2)), P(r.get("diagnostico"))] for _, r in rec.iterrows()]
        story.append(tabla(["Fecha", "V prueba", "T dev. (°C)", "R 1min (Mohm)", "R40 (Mohm)", "PI", "DAR", "Diagnóstico"], filas, [60, 50, 60, 70, 65, 45, 45, 157]))

    # --- 6. Termografías ---
    story.append(Paragraph("6. Termografías (últimas 10)", h2))
    if df_termo is None or df_termo.empty:
        story.append(Paragraph("Sin termografías registradas.", note_style))
    else:
        rec = df_termo.sort_values(["fecha_inspeccion", "id"], ascending=False).head(10)
        filas = [[P(fch(r["fecha_inspeccion"])), P(r["punto_medicion"]), P(num(r.get("hot_spot"), 1)),
                  P(num(r.get("delta_ambiente"), 1)), P(r.get("estado"))] for _, r in rec.iterrows()]
        story.append(tabla(["Fecha", "Punto", "Hot spot (°C)", "Dif. vs ambiente (°C)", "Estado"], filas, [65, 195, 80, 110, 102]))

    story.append(Paragraph(
        "Incluye únicamente registros ligados a este S/N. Los registros antiguos capturados con el nombre de la posición "
        "no aparecen hasta ligarlos al motor.", note_style))

    doc.build(story)
    buffer.seek(0)
    return buffer


def aplicar_filtros_tabla(df: pd.DataFrame, col_fecha: str = "fecha", key_suffix: str = "default") -> pd.DataFrame:
    if df.empty:
        return df

    df = df.copy()  # evita SettingWithCopyWarning y no altera el DataFrame original
    c1, c2, c3 = st.columns(3)
    col_equipo = "equipo" if "equipo" in df.columns else ("codigo_equipo" if "codigo_equipo" in df.columns else None)
    if col_equipo:
        lista_equipos = ["Todos"] + sorted([str(x) for x in df[col_equipo].dropna().unique()])
        equipo_sel = c1.selectbox("Filtrar por Serie / Equipo:", lista_equipos, key=f"f_eq_{key_suffix}")
        if equipo_sel != "Todos":
            df = df[df[col_equipo].astype(str) == equipo_sel]

    col_estado = "estado" if "estado" in df.columns else ("estatus" if "estatus" in df.columns else None)
    if col_estado:
        lista_estados = ["Todos"] + sorted([str(x) for x in df[col_estado].dropna().unique()])
        estado_sel = c2.selectbox("Filtrar por Estado:", lista_estados, key=f"f_est_{key_suffix}")
        if estado_sel != "Todos":
            df = df[df[col_estado].astype(str) == estado_sel]

    if col_fecha in df.columns and not df.empty:
        df[col_fecha] = pd.to_datetime(df[col_fecha])
        if df[col_fecha].notna().any():
            fecha_min = df[col_fecha].min().date()
            fecha_max = df[col_fecha].max().date()

            rango_fechas = c3.date_input(
                "Rango de Fechas:",
                value=(fecha_min, fecha_max),
                min_value=fecha_min,
                max_value=fecha_max,
                key=f"f_fcha_{key_suffix}"
            )

            if isinstance(rango_fechas, (list, tuple)) and len(rango_fechas) == 2:
                f_inicio, f_fin = rango_fechas
                df = df[(df[col_fecha].dt.date >= f_inicio) & (df[col_fecha].dt.date <= f_fin)]

    return df


def formatear_df_porcentajes(df):
    df_fmt = df.copy()
    for col in ["desbalance_v_ff", "desbalance_v_fn", "desbalance_i"]:
        if col in df_fmt.columns:
            df_fmt[col] = df_fmt[col].map(lambda x: f"{x:.2f}%" if pd.notnull(x) else "")
    if "factor_carga" in df_fmt.columns:
        df_fmt["factor_carga"] = df_fmt["factor_carga"].map(lambda x: f"{x:.1f}%" if pd.notnull(x) else "Sin FLA")
    if "potencia_kw" in df_fmt.columns:
        df_fmt["potencia_kw"] = df_fmt["potencia_kw"].map(lambda x: f"{x:.2f} kW" if pd.notnull(x) else "")

    df_fmt = df_fmt.rename(columns={
        "equipo": "S/N Motor",
        "posicion_actual": "Posición Actual",
        "posicion_en_fecha": "Posición a la fecha",
        "desbalance_v_ff": "Desbal. V_FF (%)",
        "desbalance_v_fn": "Desbal. V_FN (%)",
        "desbalance_i": "Desbal. I (%)",
        "factor_carga": "Factor Carga (%)",
        "potencia_kw": "Potencia Est. (kW)",
    })
    return df_fmt


# =========================================================
# 1. DASHBOARD & KPIS
# =========================================================
if opcion == "Dashboard & KPIs":
    st.title("🌊 Monitoreo Eléctrico & KPIs de Confiabilidad")
    st.caption(
        "Desbalance de voltaje según NEMA MG 1 · Aislamiento según IEEE Std 43 · "
        "Los límites de corriente y temperatura son criterios de planta (ajustables en UMBRALES)."
    )

    st.markdown("""
        <style>
        .kpi-card { background: rgba(255, 255, 255, 0.65); backdrop-filter: blur(10px); border-radius: 16px; padding: 20px; border: 1px solid rgba(255, 255, 255, 0.8); box-shadow: 0 10px 25px rgba(0,0,0,0.05); text-align: center; }
        .kpi-title { font-size: 0.85rem; color: #64748b; font-weight: 600; text-transform: uppercase; letter-spacing: 0.5px; }
        .kpi-value { font-size: 1.8rem; font-weight: 800; color: #1e293b; margin: 8px 0; }
        .kpi-status { font-size: 0.8rem; font-weight: 600; border-radius: 12px; padding: 4px 12px; display: inline-block; }
        .status-ok { background-color: #dcfce7; color: #166534; }
        .status-warning { background-color: #fef9c3; color: #854d0e; }
        .status-danger { background-color: #fee2e2; color: #991b1b; }
        .status-info { background-color: #e0f2fe; color: #0369a1; }
        .equipment-card { background: rgba(255, 255, 255, 0.5); border-radius: 14px; padding: 15px; border-left: 6px solid #cbd5e1; margin-bottom: 10px; box-shadow: 0 4px 12px rgba(0,0,0,0.03); }
        .eq-border-ok { border-left-color: #22c55e !important; }
        .eq-border-warning { border-left-color: #eab308 !important; }
        .eq-border-danger { border-left-color: #ef4444 !important; }
        .eq-border-standby { border-left-color: #0284c7 !important; }
        .eq-border-bloqueo { border-left-color: #7c3aed !important; background: rgba(124, 58, 237, 0.07) !important; }
        .status-bloqueo { background-color: #ede9fe; color: #6d28d9; }
        </style>
    """, unsafe_allow_html=True)

    with st.container():
        col_f1, col_f2, col_f3 = st.columns([1.5, 1.5, 1])
        with col_f1:
            fecha_inicio = st.date_input("Fecha Inicio", hoy() - timedelta(days=90))
        with col_f2:
            fecha_fin = st.date_input("Fecha Fin", hoy())
        with col_f3:
            st.markdown("<br>", unsafe_allow_html=True)
            if st.button("🔄 Actualizar Datos", use_container_width=True):
                limpiar_cache()
                st.rerun()

    if fecha_inicio > fecha_fin:
        st.error("La fecha de inicio no puede ser posterior a la fecha fin.")
        st.stop()

    try:
        df_equipos_todos = obtener_equipos()
        df_ev_activos = obtener_eventos_activos()
    except Exception as e:
        st.error(f"Error al cargar datos del Dashboard: {e}")
        df_equipos_todos, df_ev_activos = pd.DataFrame(), pd.DataFrame()

    # Los motores dados de baja conservan su historial pero ya no cuentan como activos instalados
    if df_equipos_todos.empty:
        df_equipos = df_equipos_todos
    else:
        df_equipos = df_equipos_todos[~df_equipos_todos["estatus"].fillna("").str.lower().str.contains("baja")].copy()

    # ---------------------------------------------------------
    # FILTRO POR ÁREA (afecta a todo el dashboard)
    # ---------------------------------------------------------
    area_sel = "Todas"
    sns_area = None
    if not df_equipos_todos.empty:
        areas_disp = sorted(df_equipos_todos["ubicacion"].fillna("Sin Ubicación").astype(str).str.strip().replace("", "Sin Ubicación").unique())
        area_sel = st.selectbox("📍 Área", ["Todas"] + areas_disp, key="dash_area")
        if area_sel != "Todas":
            ub_t = df_equipos_todos["ubicacion"].fillna("Sin Ubicación").astype(str).str.strip().replace("", "Sin Ubicación")
            df_equipos = df_equipos[df_equipos["ubicacion"].fillna("Sin Ubicación").astype(str).str.strip().replace("", "Sin Ubicación") == area_sel].copy()
            sns_area = set(df_equipos_todos[ub_t == area_sel]["no_serie"].astype(str).str.strip()) - {""}
            if not df_ev_activos.empty:
                df_ev_activos = df_ev_activos[df_ev_activos["equipo"].astype(str).str.strip().isin(sns_area)].copy()
            st.caption(f"Mostrando solo el área **{area_sel}**: indicadores, semáforo, gráficas, tendencias, reincidencias y pendientes.")

    # ---------------------------------------------------------
    # KPIS Y SEMÁFORO (el estado se DERIVA de los eventos abiertos)
    # ---------------------------------------------------------
    if df_ev_activos.empty:
        ids_criticos, ids_con_evento, ids_bloqueo, ids_todos_activos = set(), set(), set(), set()
    else:
        # Los bloqueos por mantenimiento programado no son fallas: se separan de las alertas
        df_ev_alerta = df_ev_activos[df_ev_activos["tipo_evento"] != TIPO_BLOQUEO]
        df_ev_bloqueo = df_ev_activos[df_ev_activos["tipo_evento"] == TIPO_BLOQUEO]
        ids_todos_activos = set(df_ev_activos["equipo"].astype(str).str.strip())
        ids_con_evento = set(df_ev_alerta["equipo"].astype(str).str.strip())
        ids_criticos = set(
            df_ev_alerta.loc[df_ev_alerta["severidad"].isin(["Alta", "Crítica"]), "equipo"].astype(str).str.strip()
        )
        ids_bloqueo = set(df_ev_bloqueo["equipo"].astype(str).str.strip())

    conteo = {"fuera": 0, "standby": 0, "critico": 0, "alerta": 0, "bloqueo": 0, "mantenimiento": 0, "ok": 0}
    clasificacion = {}
    if not df_equipos.empty:
        for _, row in df_equipos.iterrows():
            cat = clasificar_equipo(row, ids_criticos, ids_con_evento, frozenset(ids_bloqueo))
            clasificacion[_s(row["no_serie"]).strip()] = cat
            conteo[cat] += 1

    if ids_todos_activos:
        seriales_cat = set(df_equipos_todos["no_serie"].astype(str).str.strip()) if not df_equipos_todos.empty else set()
        huerfanos = sorted(ids_todos_activos - seriales_cat)
        if huerfanos:
            st.warning(
                "Hay eventos abiertos ligados a un identificador que no es un S/N del catálogo "
                f"({', '.join(huerfanos)}). No se asignan a ningún motor; edítalos en Registro de Eventos."
            )

    total_equipos = len(df_equipos)
    alertas_criticas = conteo["critico"]
    alertas_advertencia = conteo["alerta"]
    equipos_fuera = conteo["fuera"]
    equipos_standby = conteo["standby"]
    total_alertas_activas = alertas_criticas + alertas_advertencia

    if total_equipos > 0:
        penalizacion = ((alertas_criticas * 20) + (alertas_advertencia * 8) + (equipos_fuera * 15)) / total_equipos
        salud_global = max(0, min(100, int(100 - penalizacion)))
    else:
        salud_global = 100

    if salud_global >= 85:
        salud_clase, salud_txt = "status-ok", "🟢 Óptimo"
    elif salud_global >= 60:
        salud_clase, salud_txt = "status-warning", "🟡 Atención"
    else:
        salud_clase, salud_txt = "status-danger", "🔴 Crítico"

    st.markdown("<br>", unsafe_allow_html=True)
    kpi1, kpi2, kpi3, kpi4, kpi5, kpi6 = st.columns(6)
    with kpi1:
        st.markdown(f"<div class='kpi-card'><div class='kpi-title'>Salud Global</div><div class='kpi-value'>{salud_global}%</div><span class='kpi-status {salud_clase}'>{salud_txt}</span></div>", unsafe_allow_html=True)
    with kpi2:
        st.markdown(f"<div class='kpi-card'><div class='kpi-title'>Total Activos</div><div class='kpi-value'>{total_equipos}</div><span class='kpi-status status-ok'>⚙️ Registrados</span></div>", unsafe_allow_html=True)
    with kpi3:
        st.markdown(f"<div class='kpi-card'><div class='kpi-title'>Standby</div><div class='kpi-value' style='color:#0284c7;'>{equipos_standby}</div><span class='kpi-status status-info'>⏸️ Reserva</span></div>", unsafe_allow_html=True)
    with kpi4:
        st.markdown(f"<div class='kpi-card'><div class='kpi-title'>Fuera de Servicio</div><div class='kpi-value' style='color:#ef4444;'>{equipos_fuera}</div><span class='kpi-status status-danger'>🔴 Inactivos</span></div>", unsafe_allow_html=True)
    with kpi5:
        st.markdown(f"<div class='kpi-card'><div class='kpi-title'>Alertas Activas</div><div class='kpi-value' style='color:#eab308;'>{total_alertas_activas}</div><span class='kpi-status status-warning'>⚠️ {alertas_criticas} crítica(s)</span></div>", unsafe_allow_html=True)

    with kpi6:
        st.markdown(f"<div class='kpi-card'><div class='kpi-title'>Bloqueados</div><div class='kpi-value' style='color:#7c3aed;'>{conteo['bloqueo']}</div><span class='kpi-status status-bloqueo'>🔒 Mantto. programado</span></div>", unsafe_allow_html=True)

    if conteo["bloqueo"]:
        pos_bloq = [
            str(r["codigo_equipo"]).strip() for _, r in df_equipos.iterrows()
            if clasificacion.get(_s(r["no_serie"]).strip()) == "bloqueo"
        ]
        st.info(f"🔒 Bloqueados por mantenimiento programado ({conteo['bloqueo']}): {', '.join(pos_bloq)}. No cuentan como alerta.")

    st.markdown("<br><br>", unsafe_allow_html=True)

    tab_fleet, tab_radar, tab_scatter, tab_tend, tab_reinc, tab_pend = st.tabs([
        "🎛️ Estado de Equipos (Semáforo)", "📐 Diagrama Fasorial", "📈 Factor de Carga vs. Salud",
        "📉 Tendencia por Motor", "🔁 Reincidencias y Resumen Mensual", "📌 Pendientes"
    ])

    # --- Semáforo por área ---
    with tab_fleet:
        st.subheader("Estado de Salud por Área y Posición Operativa")
        if df_equipos.empty:
            st.info("No hay equipos registrados en el catálogo.")
        else:
            df_eq_view = df_equipos.copy()
            df_eq_view["ubicacion"] = df_eq_view["ubicacion"].fillna("Sin Ubicación").astype(str).str.strip()

            estilos = {
                "fuera": ("eq-border-danger", None),
                "standby": ("eq-border-standby", "⏸️ Standby"),
                "critico": ("eq-border-danger", "🚨 Alerta crítica (evento abierto)"),
                "alerta": ("eq-border-warning", "⚠️ Evento abierto"),
                "bloqueo": ("eq-border-bloqueo", "🔒 Bloqueado (mantenimiento programado)"),
                "mantenimiento": ("eq-border-warning", "🛠️ En Mantenimiento"),
                "ok": ("eq-border-ok", None),
            }

            for ub in sorted(df_eq_view["ubicacion"].unique()):
                df_grupo = df_eq_view[df_eq_view["ubicacion"] == ub]
                with st.expander(f"📍 Área: {ub} ({len(df_grupo)} activos)", expanded=True):
                    cols_grid = st.columns(3)
                    for idx, row in df_grupo.reset_index(drop=True).iterrows():
                        serial = str(row["no_serie"]).strip()
                        codigo = str(row["codigo_equipo"]).strip()
                        cat = clasificacion.get(serial, "ok")
                        st_color, badge_txt = estilos[cat]
                        if badge_txt is None:
                            icono = "🔴" if cat == "fuera" else "🟢"
                            badge_txt = f"{icono} {_s(row.get('estatus')) or 'Operativo'}"

                        with cols_grid[idx % 3]:
                            st.markdown(f"""
                                <div class='equipment-card {st_color}'>
                                    <strong style='font-size: 1.1rem; color: #1e293b;'>{esc_html(codigo)}</strong>
                                    <span style='font-size: 0.8rem; color: #64748b;'>(S/N: {esc_html(serial)})</span><br>
                                    <span style='font-size: 0.85rem; color: #475569;'>{esc_html(_s(row.get('marca_modelo')) or 'N/A')} | {_f(row.get('potencia_hp')):g} HP</span><br>
                                    <div style='margin-top: 8px;'>
                                        <span class='kpi-status' style='background: #f1f5f9; color: #334155;'>FLA: {_f(row.get('corriente_nom')):g} A</span>
                                        <span style='float: right; font-size:0.8rem; font-weight:bold;{' color:#6d28d9;' if cat == 'bloqueo' else ''}'>{esc_html(badge_txt)}</span>
                                    </div>
                                </div>
                            """, unsafe_allow_html=True)

    # --- Datos de inspección dentro del rango de fechas seleccionado ---
    df_insp_all = obtener_datos()
    if df_insp_all.empty:
        df_rango = df_insp_all
    else:
        df_rango = df_insp_all.copy()
        df_rango["fecha_dt"] = pd.to_datetime(df_rango["fecha"])
        df_rango = df_rango[(df_rango["fecha_dt"].dt.date >= fecha_inicio) & (df_rango["fecha_dt"].dt.date <= fecha_fin)]
        if sns_area is not None:
            _mapa_area = mapa_nombre_a_sn(df_equipos)
            df_rango = df_rango[df_rango["equipo"].astype(str).str.strip().str.upper().map(_mapa_area).isin(sns_area)]

    def ultimo_por_equipo(df_in: pd.DataFrame) -> pd.DataFrame:
        """Última lectura de cada equipo (fila completa, no mezcla columnas de distintos días)."""
        return df_in.sort_values(["fecha_dt", "id"]).drop_duplicates("equipo", keep="last").reset_index(drop=True)

    with tab_radar:
        st.subheader("📐 Diagrama Fasorial Trifásico")
        if df_rango.empty:
            st.info("No hay registros de inspección en el rango de fechas seleccionado.")
        else:
            df_reciente = ultimo_por_equipo(df_rango)
            col_eq, col_tipo = st.columns([2, 1])
            with col_eq:
                pos_por_sn = dict(zip(df_reciente["equipo"], df_reciente["posicion_actual"]))
                equipo_sel = st.selectbox(
                    "Selecciona S/N Motor:", df_reciente["equipo"].tolist(), key="select_fasorial",
                    format_func=lambda sn: sn if _s(pos_por_sn.get(sn)).strip().upper() in ("", str(sn).strip().upper())
                    else f"{sn} — {_s(pos_por_sn.get(sn)).strip()}"
                )
            with col_tipo:
                tipo_param = st.radio("Parámetro:", ["Corriente (A)", "Voltaje (V)"], horizontal=True, key="radio_fasorial")

            datos_eq = df_reciente[df_reciente["equipo"] == equipo_sel].iloc[0]
            if tipo_param == "Corriente (A)":
                magnitudes = [_f(datos_eq.get("i_a")), _f(datos_eq.get("i_b")), _f(datos_eq.get("i_c"))]
                unidad = "A"
            else:
                magnitudes = [_f(datos_eq.get("v_ab")), _f(datos_eq.get("v_bc")), _f(datos_eq.get("v_ca"))]
                unidad = "V"

            st.caption(f"Última lectura: {pd.to_datetime(datos_eq['fecha']).strftime('%d/%m/%Y')}")
            fig_vector = go.Figure()
            for ang, mag, fase, color in zip([0, 120, 240], magnitudes, ["Fase A", "Fase B", "Fase C"], ["#e74c3c", "#f1c40f", "#3498db"]):
                fig_vector.add_trace(go.Scatterpolar(r=[0, mag], theta=[ang, ang], mode="lines+markers", name=f"{fase}: {mag:.1f} {unidad}", line=dict(color=color, width=4)))

            fig_vector.update_layout(polar=dict(radialaxis=dict(visible=True), angularaxis=dict(tickvals=[0, 120, 240], ticktext=["0° (L1)", "120° (L2)", "240° (L3)"])), height=400)
            st.plotly_chart(fig_vector, use_container_width=True)

    with tab_scatter:
        st.subheader("📈 Análisis de Parámetros Operativos")
        st.caption(
            "Factor de carga: crítico por encima del factor de servicio de cada motor (115% si no está capturado). "
            "Desbalance de corriente: 5% / 10% son criterios de planta; NEMA MG 1 define límites para desbalance de voltaje."
        )
        if df_rango.empty:
            st.info("No hay registros de inspección en el rango de fechas seleccionado.")
        else:
            df_graf = ultimo_por_equipo(df_rango)

            def clasif_desbalance(val):
                if val > UMBRALES["desb_i_crit"]:
                    return "Crítico (>10%)"
                if val > UMBRALES["desb_i_adv"]:
                    return "Advertencia (5-10%)"
                return "Normal (<5%)"

            def clasif_fc(row):
                fc = row["factor_carga"]
                if pd.isna(fc):
                    return "Sin FLA"
                crit = limite_critico_fc(row.get("fs_cat"))
                if fc > crit:
                    return "Sobrecarga Crítica (> F.S.)"
                if fc > UMBRALES["fc_adv"]:
                    return "Sobrecarga Leve (100% a F.S.)"
                if fc >= 70.0:
                    return "Óptimo (70-100%)"
                return "Subcarga (<70%)"

            df_graf["semaforo_desbal"] = df_graf["desbalance_i"].apply(clasif_desbalance)
            df_graf["semaforo_fc"] = df_graf.apply(clasif_fc, axis=1)

            # Eje X: S/N arriba y la etiqueta (posición donde está instalado) debajo
            def etiqueta_eje(r):
                sn = _s(r["equipo"]).strip()
                pos = _s(r.get("posicion_actual")).strip()
                return sn if (not pos or pos.upper() == sn.upper()) else f"{sn}<br>{pos}"

            df_graf["etiqueta_eje"] = df_graf.apply(etiqueta_eje, axis=1)

            color_map_db = {"Normal (<5%)": "#22c55e", "Advertencia (5-10%)": "#eab308", "Crítico (>10%)": "#ef4444"}
            color_map_fc = {
                "Subcarga (<70%)": "#0284c7",
                "Óptimo (70-100%)": "#22c55e",
                "Sobrecarga Leve (100% a F.S.)": "#eab308",
                "Sobrecarga Crítica (> F.S.)": "#ef4444",
            }

            sin_fla = df_graf[df_graf["factor_carga"].isna()]["equipo"].tolist()
            if sin_fla:
                st.warning(f"Sin FLA en el catálogo (no se calcula factor de carga): {', '.join(sin_fla)}")

            c_g1, c_g2 = st.columns(2)
            with c_g1:
                df_fc = df_graf.dropna(subset=["factor_carga"])
                if df_fc.empty:
                    st.info("Ningún equipo con inspección tiene FLA registrado.")
                else:
                    fig_fc = px.bar(
                        df_fc, x="etiqueta_eje", y="factor_carga", color="semaforo_fc",
                        labels={"etiqueta_eje": "S/N / Posición"},
                        color_discrete_map=color_map_fc,
                        title="Factor de Carga (%) vs. Factor de Servicio"
                    )
                    fig_fc.add_hline(y=100, line_dash="dash", line_color="#eab308", annotation_text="Nominal (100%)")
                    st.plotly_chart(fig_fc, use_container_width=True)

            with c_g2:
                fig_db = px.bar(
                    df_graf, x="etiqueta_eje", y="desbalance_i", color="semaforo_desbal",
                    labels={"etiqueta_eje": "S/N / Posición"},
                    color_discrete_map=color_map_db,
                    title="Desbalance de Corriente (%)"
                )
                fig_db.add_hline(y=UMBRALES["desb_i_adv"], line_dash="dash", line_color="#eab308", annotation_text="Alerta (5%)")
                fig_db.add_hline(y=UMBRALES["desb_i_crit"], line_dash="dash", line_color="#ef4444", annotation_text="Crítico (10%)")
                st.plotly_chart(fig_db, use_container_width=True)

    # --- Pendientes: se calcula con la información actual, sin depender del rango de fechas de arriba ---
    # --- Tendencia de un motor a lo largo del tiempo (por S/N) ---
    with tab_tend:
        st.subheader("Tendencia de un motor en el tiempo")
        st.caption("Muestra cómo evoluciona un solo motor (por S/N) para detectar deterioro antes de que falle. "
                   "Solo usa lecturas capturadas con su S/N; las antiguas capturadas con el nombre de la posición no se mezclan.")
        if df_equipos_todos.empty:
            st.info("No hay equipos registrados en el catálogo.")
        else:
            cat_t = df_equipos_todos[df_equipos_todos["no_serie"].astype(str).str.strip() != ""].copy()
            if sns_area is not None:
                cat_t = cat_t[cat_t["no_serie"].astype(str).str.strip().isin(sns_area)]
            if cat_t.empty:
                st.info("Ningún motor tiene S/N asignado todavía.")
            else:
                cat_t["_et"] = cat_t["no_serie"].astype(str).str.strip() + "  |  " + cat_t["codigo_equipo"].astype(str).str.strip()
                opciones_t = sorted(cat_t["_et"].tolist())
                c_t1, c_t2 = st.columns([2, 1])
                sel_t = c_t1.selectbox("Motor (S/N | posición actual)", opciones_t, key="tend_motor")
                periodo_t = c_t2.selectbox("Periodo", ["Últimos 3 meses", "Últimos 6 meses", "Último año", "Todo el historial"], index=2, key="tend_periodo")
                dias_t = {"Últimos 3 meses": 90, "Últimos 6 meses": 180, "Último año": 365}.get(periodo_t)
                desde_t = (pd.Timestamp(hoy()) - pd.Timedelta(days=dias_t)) if dias_t else None

                fila_t = cat_t[cat_t["_et"] == sel_t].iloc[0]
                sn_t = _s(fila_t["no_serie"]).strip()
                fla_t = _f(fila_t.get("corriente_nom"))
                lim_fc_crit = limite_critico_fc(fila_t.get("factor_servicio"))

                d_el = recortar_por_fecha(filtrar_por_sn(df_insp_all, "equipo", sn_t), "fecha", desde_t)
                d_te = recortar_por_fecha(filtrar_por_sn(obtener_termografias(), "equipo_id", sn_t), "fecha_inspeccion", desde_t)
                d_ai = recortar_por_fecha(filtrar_por_sn(obtener_pruebas_aislamiento(), "equipo", sn_t), "fecha_hora", desde_t)

                if d_el.empty and d_te.empty and d_ai.empty:
                    st.info("Este motor no tiene lecturas en el periodo elegido.")
                else:
                    # Resumen de la última lectura contra la anterior
                    m_t1, m_t2, m_t3, m_t4 = st.columns(4)
                    u, dlt = variacion_ultima_lectura(d_el["i_promedio"]) if not d_el.empty else (None, None)
                    m_t1.metric("Corriente prom. (A)", f"{u:.1f}" if u is not None else "—", delta=f"{dlt:+.1f}" if dlt is not None else None, delta_color="off")
                    u, dlt = variacion_ultima_lectura(d_el["factor_carga"]) if not d_el.empty else (None, None)
                    m_t2.metric("Factor de carga (%)", f"{u:.1f}" if u is not None else "—", delta=f"{dlt:+.1f}" if dlt is not None else None, delta_color="inverse")
                    u, dlt = variacion_ultima_lectura(d_el["desbalance_i"]) if not d_el.empty else (None, None)
                    m_t3.metric("Desbalance I (%)", f"{u:.2f}" if u is not None else "—", delta=f"{dlt:+.2f}" if dlt is not None else None, delta_color="inverse")
                    u, dlt = variacion_ultima_lectura(d_te["hot_spot"]) if not d_te.empty else (None, None)
                    m_t4.metric("Hot spot (°C)", f"{u:.1f}" if u is not None else "—", delta=f"{dlt:+.1f}" if dlt is not None else None, delta_color="inverse")
                    st.caption("El cambio se compara contra la lectura anterior del mismo motor (en rojo si sube).")

                    # Escala vertical opcional por gráfica (por defecto, automática)
                    rangos = {}
                    with st.expander("📏 Escala de las gráficas (opcional)", expanded=False):
                        st.caption("Por defecto cada gráfica ajusta su escala sola. Marca «Manual» para fijar el mínimo y el máximo del eje vertical.")
                        for clave, nombre in (
                            ("i_prom", "Corriente promedio (A)"), ("fc", "Factor de carga (%)"), ("desb_i", "Desbalance de corriente (%)"),
                            ("i_fases", "Corriente por fase (A)"), ("v_ll", "Voltaje entre fases (V)"), ("v_fn", "Voltaje fase-neutro (V)"),
                            ("hot", "Temperatura hot spot (°C)"), ("r40", "Resistencia a 40 °C (MΩ)"), ("pi", "Índice de polarización"),
                        ):
                            cm, cmin, cmax = st.columns([2, 1, 1])
                            manual = cm.checkbox(f"{nombre}: Manual", key=f"esc_m_{clave}_{sn_t}")
                            vmin = cmin.number_input("Mín", value=0.0, key=f"esc_lo_{clave}_{sn_t}", disabled=not manual, label_visibility="collapsed")
                            vmax = cmax.number_input("Máx", value=100.0, key=f"esc_hi_{clave}_{sn_t}", disabled=not manual, label_visibility="collapsed")
                            if manual and vmin < vmax:
                                rangos[clave] = (vmin, vmax)
                            else:
                                rangos[clave] = None
                                if manual:
                                    cm.warning("El mínimo debe ser menor que el máximo; se usa escala automática.")

                    st.markdown("##### ⚡ Lecturas eléctricas")
                    if d_el.empty:
                        st.info("Sin inspecciones eléctricas en el periodo.")
                    else:
                        lim_i = [(fla_t, "#ef4444", f"FLA {fla_t:g} A")] if fla_t > 0 else []
                        st.plotly_chart(figura_tendencia(d_el, "i_promedio", "Corriente promedio", "A", lim_i, rango=rangos["i_prom"]), use_container_width=True)
                        if fla_t <= 0:
                            st.caption("Este motor no tiene corriente nominal en el catálogo; no se muestra su límite ni el factor de carga.")
                        else:
                            st.plotly_chart(figura_tendencia(
                                d_el, "factor_carga", "Factor de carga", "%",
                                [(UMBRALES["fc_adv"], "#eab308", "Adv. 100%"), (lim_fc_crit, "#ef4444", f"Crítico {lim_fc_crit:g}%")],
                                rango=rangos["fc"]),
                                use_container_width=True)
                        st.plotly_chart(figura_tendencia(
                            d_el, "desbalance_i", "Desbalance de corriente", "%",
                            [(UMBRALES["desb_i_adv"], "#eab308", "Adv. 5%"), (UMBRALES["desb_i_crit"], "#ef4444", "Crítico 10%")],
                            rango=rangos["desb_i"]),
                            use_container_width=True)
                        c_fa1, c_fa2 = st.columns(2)
                        with c_fa1:
                            st.plotly_chart(figura_fases(
                                d_el, {"i_a": "Fase A", "i_b": "Fase B", "i_c": "Fase C"},
                                "Corriente por fase", "A", [(fla_t, "#ef4444", f"FLA {fla_t:g} A")], rango=rangos["i_fases"]),
                                use_container_width=True)
                        with c_fa2:
                            st.plotly_chart(figura_fases(
                                d_el, {"v_ab": "A-B", "v_bc": "B-C", "v_ca": "C-A"},
                                "Voltaje entre fases (línea-línea)", "V", rango=rangos["v_ll"]), use_container_width=True)
                        if d_el[["v_an", "v_bn", "v_cn"]].notna().any().any():
                            st.plotly_chart(figura_fases(
                                d_el, {"v_an": "A-N", "v_bn": "B-N", "v_cn": "C-N"},
                                "Voltaje fase-neutro", "V", rango=rangos["v_fn"]), use_container_width=True)

                    st.markdown("##### 🌡️ Termografía (hot spot por punto)")
                    if d_te.empty:
                        st.info("Sin termografías en el periodo.")
                    else:
                        st.plotly_chart(figura_tendencia(
                            d_te, "hot_spot", "Temperatura máxima por punto de medición", "°C",
                            [(UMBRALES["termo_hot_adv"], "#eab308", "Adv. 70 °C"), (UMBRALES["termo_hot_crit"], "#ef4444", "Crítico 85 °C")],
                            col_serie="punto_medicion", rango=rangos["hot"]), use_container_width=True)

                    st.markdown("##### 🧪 Aislamiento")
                    if d_ai.empty:
                        st.info("Sin pruebas de aislamiento en el periodo.")
                    else:
                        c_ai1, c_ai2 = st.columns(2)
                        with c_ai1:
                            st.plotly_chart(figura_tendencia(
                                d_ai, "r_40c_mohm", "Resistencia corregida a 40 °C", "MΩ",
                                [(UMBRALES["aisl_r40_crit"], "#ef4444", "Crítico"), (UMBRALES["aisl_r40_alerta"], "#eab308", "Alerta")],
                                rango=rangos["r40"]),
                                use_container_width=True)
                        with c_ai2:
                            st.plotly_chart(figura_tendencia(
                                d_ai, "pi", "Índice de polarización (PI)", "PI",
                                [(UMBRALES["aisl_pi_crit"], "#ef4444", "Crítico"), (UMBRALES["aisl_pi_min"], "#eab308", "Mínimo")],
                                rango=rangos["pi"]),
                                use_container_width=True)

    # --- Motores reincidentes y resumen del mes ---
    with tab_reinc:
        st.subheader("🔁 Motores reincidentes")
        st.caption("Cuenta los eventos registrados por S/N. Solo refleja lo que se capturó en la app. "
                   "Los bloqueos programados no se consideran fallas, salvo que marques la casilla.")
        try:
            df_ev_todos = obtener_eventos()
        except Exception as e:
            st.error(f"No se pudieron cargar los eventos: {e}")
            df_ev_todos = pd.DataFrame()

        pos_por_sn_r = {
            _s(r["no_serie"]).strip(): _s(r["codigo_equipo"]).strip()
            for _, r in df_equipos_todos.iterrows() if _s(r["no_serie"]).strip()
        } if not df_equipos_todos.empty else {}

        c_r1, c_r2 = st.columns([2, 2])
        per_r = c_r1.selectbox("Periodo", ["Últimos 3 meses", "Últimos 6 meses", "Último año", "Todo el historial"], index=1, key="reinc_per")
        incl_bl = c_r2.checkbox("Incluir bloqueos programados", value=False, key="reinc_bl")
        dias_r = {"Últimos 3 meses": 90, "Últimos 6 meses": 180, "Último año": 365}.get(per_r)
        desde_r = (pd.Timestamp(hoy()) - pd.Timedelta(days=dias_r)) if dias_r else None

        rank = ranking_reincidentes(df_ev_todos, desde_r, incl_bl, sns_area)
        if rank.empty:
            st.info("No hay eventos en el periodo para este filtro.")
        else:
            rep_ = rank[rank["eventos"] >= 2]
            m_r1, m_r2, m_r3 = st.columns(3)
            m_r1.metric("Motores con eventos", len(rank))
            m_r2.metric("Reincidentes (2 o más)", len(rep_))
            m_r3.metric("Eventos en el periodo", int(rank["eventos"].sum()))

            vista_r = pd.DataFrame({
                "S/N": rank["equipo"],
                "Posición actual": rank["equipo"].map(pos_por_sn_r).fillna(""),
                "Eventos": rank["eventos"],
                "Abiertos": rank["abiertos"],
                "Tipo más frecuente": rank["tipo_mas_frecuente"],
                "Último evento": rank["ultimo"].dt.strftime("%d/%m/%Y"),
            })
            top = rank.head(10).copy()
            top["etiqueta"] = top["equipo"] + "<br>" + top["equipo"].map(pos_por_sn_r).fillna("")
            fig_r = go.Figure(go.Bar(x=top["etiqueta"], y=top["eventos"], marker_color="#ef4444"))
            fig_r.update_layout(title="Motores con más eventos (top 10)", yaxis_title="Eventos", height=320,
                                margin=dict(l=10, r=10, t=50, b=10))
            fig_r.update_yaxes(dtick=1)
            st.plotly_chart(fig_r, use_container_width=True)
            st.dataframe(vista_r, use_container_width=True, hide_index=True)

        st.divider()
        st.subheader("🗓️ Resumen del mes")
        st.caption("Resumen de un mes con lo registrado en la app. Las horas fuera de servicio solo incluyen eventos que iniciaron "
                   "ese mes y ya tienen hora de cierre.")
        hoy_r = hoy()
        meses_nombres = ["Enero", "Febrero", "Marzo", "Abril", "Mayo", "Junio", "Julio", "Agosto", "Septiembre", "Octubre", "Noviembre", "Diciembre"]
        opciones_mes = []
        y_, m_ = hoy_r.year, hoy_r.month
        for _ in range(24):
            opciones_mes.append((y_, m_))
            m_ -= 1
            if m_ == 0:
                y_, m_ = y_ - 1, 12
        sel_mes = st.selectbox("Mes", opciones_mes, format_func=lambda ym: f"{meses_nombres[ym[1] - 1]} {ym[0]}", key="resumen_mes")

        mapa_r = mapa_nombre_a_sn(df_equipos_todos)
        res_m = resumen_mensual(df_ev_todos, df_insp_all, obtener_termografias(), obtener_pruebas_aislamiento(),
                                sel_mes[0], sel_mes[1], mapa_r, sns_area)
        g1, g2, g3, g4 = st.columns(4)
        g1.metric("Eventos nuevos (fallas)", res_m["nuevos"])
        g2.metric("🔒 Bloqueos programados", res_m["bloqueos"])
        g3.metric("Eventos cerrados", res_m["cerrados"])
        g4.metric("Horas fuera (cerrados)", f"{res_m['horas_falla'] + res_m['horas_bloqueo']:.1f}",
                  delta=f"{res_m['horas_bloqueo']:.1f} h de bloqueo", delta_color="off")
        h1, h2, h3 = st.columns(3)
        h1.metric("Inspecciones eléctricas", res_m["insp"], delta=f"{res_m['insp_criticas']} críticas" if res_m["insp_criticas"] else None, delta_color="inverse")
        h2.metric("Termografías", res_m["termo"], delta=f"{res_m['termo_criticas']} críticas" if res_m["termo_criticas"] else None, delta_color="inverse")
        h3.metric("Pruebas de aislamiento", res_m["aisla"], delta=f"{res_m['aisla_criticas']} críticas" if res_m["aisla_criticas"] else None, delta_color="inverse")

        df_ev_mes = res_m["df_eventos"]
        if isinstance(df_ev_mes, pd.DataFrame) and not df_ev_mes.empty:
            with st.expander(f"Eventos iniciados en el mes ({len(df_ev_mes)})", expanded=False):
                st.dataframe(pd.DataFrame({
                    "Fecha": pd.to_datetime(df_ev_mes["fecha_hora"]).dt.strftime("%d/%m/%Y %H:%M"),
                    "S/N": df_ev_mes["equipo"].astype(str).str.strip(),
                    "Posición actual": df_ev_mes["equipo"].astype(str).str.strip().map(pos_por_sn_r).fillna(""),
                    "Tipo": df_ev_mes["tipo_evento"],
                    "Severidad": df_ev_mes["severidad"],
                    "Estatus": df_ev_mes["estatus"],
                }), use_container_width=True, hide_index=True)

    with tab_pend:
        st.subheader("📌 Pendientes")
        st.caption("Se calcula con la información actual (no depende del rango de fechas de arriba). "
                   "Las frecuencias de revisión son un criterio de planta: ajústalas aquí según tu programa.")

        mapa_sn = mapa_nombre_a_sn(df_equipos_todos)
        pos_por_sn = {
            _s(r["no_serie"]).strip(): _s(r["codigo_equipo"]).strip()
            for _, r in df_equipos_todos.iterrows() if _s(r["no_serie"]).strip()
        } if not df_equipos_todos.empty else {}

        # 1) Eventos abiertos / en revisión, con el tiempo que llevan abiertos
        df_ev_pend = pd.DataFrame()
        if not df_ev_activos.empty:
            df_ev_pend = df_ev_activos.copy()
            df_ev_pend["_td"] = ahora() - pd.to_datetime(df_ev_pend["fecha_hora"])
            df_ev_pend["_dias"] = df_ev_pend["_td"].dt.days.clip(lower=0)
            df_ev_pend = df_ev_pend.sort_values("_dias", ascending=False)

        n_bloqueos_act = int((df_ev_pend["tipo_evento"] == TIPO_BLOQUEO).sum()) if not df_ev_pend.empty else 0
        n_ev_fallas = len(df_ev_pend) - n_bloqueos_act
        n_ev_viejos = int(((df_ev_pend["_dias"] >= DIAS_EVENTO_ANTIGUO) & (df_ev_pend["tipo_evento"] != TIPO_BLOQUEO)).sum()) if not df_ev_pend.empty else 0

        # 2) Última lectura de cada motor fuera de límite
        df_fuera = pd.DataFrame()
        if not df_insp_all.empty:
            d_ult = df_insp_all.copy()
            d_ult["sn"] = d_ult["equipo"].astype(str).str.strip().str.upper().map(mapa_sn)
            d_ult["fecha_dt"] = pd.to_datetime(d_ult["fecha"], errors="coerce")
            d_ult = d_ult.dropna(subset=["sn", "fecha_dt"]).sort_values(["fecha_dt", "id"]).drop_duplicates("sn", keep="last")
            df_fuera = d_ult[d_ult["estado"].isin(["Crítico", "Advertencia"])]
            # Solo motores que siguen instalados (no Baja)
            sns_activos = set(df_equipos["no_serie"].astype(str).str.strip()) if not df_equipos.empty else set()
            df_fuera = df_fuera[df_fuera["sn"].isin(sns_activos)]

        # 3) Revisiones vencidas (inspección eléctrica, termografía, aislamiento)
        st.markdown("##### ⏱️ Frecuencia de revisión")
        c_fr1, c_fr2, c_fr3 = st.columns(3)
        dias_insp = c_fr1.number_input("Inspección eléctrica cada (días)", min_value=1, value=FRECUENCIAS_DIAS["inspeccion"], step=1, key="frec_insp")
        dias_term = c_fr2.number_input("Termografía cada (días)", min_value=1, value=FRECUENCIAS_DIAS["termografia"], step=1, key="frec_term")
        dias_aisl = c_fr3.number_input("Prueba de aislamiento cada (días)", min_value=1, value=FRECUENCIAS_DIAS["aislamiento"], step=1, key="frec_aisl")
        incluir_standby = st.checkbox("Incluir motores en Standby en las revisiones vencidas", value=False, key="pend_standby")
        estatus_rev = ("operativo", "standby") if incluir_standby else ("operativo",)

        hoy_f = hoy()
        v_insp = calcular_vencidos(df_equipos, ultima_fecha_por_motor(df_insp_all, "equipo", "fecha", mapa_sn), dias_insp, hoy_f, estatus_rev)
        v_term = calcular_vencidos(df_equipos, ultima_fecha_por_motor(obtener_termografias(), "equipo_id", "fecha_inspeccion", mapa_sn), dias_term, hoy_f, estatus_rev)
        v_aisl = calcular_vencidos(df_equipos, ultima_fecha_por_motor(obtener_pruebas_aislamiento(), "equipo", "fecha_hora", mapa_sn), dias_aisl, hoy_f, estatus_rev)

        # Resumen
        st.markdown("<br>", unsafe_allow_html=True)
        m1, m2, m3, m4 = st.columns(4)
        m1.metric("Eventos abiertos", n_ev_fallas, delta=f"{n_ev_viejos} con ≥{DIAS_EVENTO_ANTIGUO} días" if n_ev_viejos else None, delta_color="inverse")
        m2.metric("🔒 Bloqueos activos", n_bloqueos_act)
        m3.metric("Lecturas fuera de límite", len(df_fuera))
        m4.metric("Revisiones vencidas", len(v_insp) + len(v_term) + len(v_aisl))

        # --- Detalle ---
        st.markdown("##### 1. Eventos abiertos y bloqueos")
        if df_ev_pend.empty:
            st.success("No hay eventos abiertos. ✅")
        else:
            vista_ev = pd.DataFrame({
                "ID": df_ev_pend["id"].astype(int),
                "S/N": df_ev_pend["equipo"].astype(str).str.strip(),
                "Posición actual": df_ev_pend["equipo"].astype(str).str.strip().map(pos_por_sn).fillna(""),
                "Tipo": df_ev_pend["tipo_evento"],
                "Severidad": df_ev_pend["severidad"],
                "Estatus": df_ev_pend["estatus"],
                "Desde": pd.to_datetime(df_ev_pend["fecha_hora"]).dt.strftime("%d/%m/%Y %H:%M"),
                "Tiempo abierto": df_ev_pend["_td"].apply(formatear_duracion),
            })
            st.dataframe(vista_ev, use_container_width=True, hide_index=True)
            if n_ev_viejos:
                st.warning(f"{n_ev_viejos} evento(s) llevan {DIAS_EVENTO_ANTIGUO} días o más abiertos: confirma si ya se pueden cerrar o actualiza su estatus.")

        st.markdown("##### 2. Motores cuya última lectura está fuera de límite")
        if df_fuera.empty:
            st.success("Todas las últimas lecturas están dentro de límite. ✅")
        else:
            vista_fuera = pd.DataFrame({
                "S/N": df_fuera["sn"],
                "Posición actual": df_fuera["sn"].map(pos_por_sn).fillna(""),
                "Fecha": df_fuera["fecha_dt"].dt.strftime("%d/%m/%Y"),
                "Estado": df_fuera["estado"],
                "Desbal. I (%)": df_fuera["desbalance_i"].round(2),
                "Factor carga (%)": df_fuera["factor_carga"].round(1),
            }).sort_values("Estado")
            st.dataframe(vista_fuera, use_container_width=True, hide_index=True)

        st.markdown("##### 3. Revisiones vencidas")
        for titulo, df_v, dias_lim in (
            ("Inspección eléctrica", v_insp, dias_insp),
            ("Termografía", v_term, dias_term),
            ("Prueba de aislamiento", v_aisl, dias_aisl),
        ):
            with st.expander(f"{titulo}: {len(df_v)} motor(es) vencido(s) (más de {dias_lim} días)", expanded=False):
                if df_v.empty:
                    st.success("Todo al corriente. ✅")
                else:
                    st.dataframe(df_v, use_container_width=True, hide_index=True)

        st.markdown("##### 4. Calidad de datos")
        sin_sn_lista = df_equipos[df_equipos["no_serie"].astype(str).str.strip() == ""]["codigo_equipo"].astype(str).tolist() if not df_equipos.empty else []
        sin_fla_lista = []
        if not df_equipos.empty:
            fla_serie = pd.to_numeric(df_equipos["corriente_nom"], errors="coerce")
            sin_fla_lista = df_equipos[(fla_serie.isna()) | (fla_serie <= 0)]["codigo_equipo"].astype(str).tolist()
        c_cd1, c_cd2 = st.columns(2)
        with c_cd1:
            if sin_sn_lista:
                st.warning(f"**Sin S/N ({len(sin_sn_lista)}):** {', '.join(sin_sn_lista)}. Asígnalo en Catálogo → Modificar / Reubicar.")
            else:
                st.success("Todos los motores tienen S/N. ✅")
        with c_cd2:
            if sin_fla_lista:
                st.warning(f"**Sin corriente nominal ({len(sin_fla_lista)}):** {', '.join(sin_fla_lista)}. No se calcula su factor de carga.")
            else:
                st.success("Todos los motores tienen corriente nominal. ✅")

        df_nombres = obtener_nombres_historial()
        if not df_nombres.empty:
            sns_cat_up = {s.upper() for s in pos_por_sn.keys()}
            sin_ligar = df_nombres[~df_nombres["nombre"].astype(str).str.upper().isin(sns_cat_up)]
            if not sin_ligar.empty:
                with st.expander(f"Historial ligado a un nombre y no a un S/N: {sin_ligar['nombre'].nunique()} nombre(s)", expanded=False):
                    resumen_sl = sin_ligar.groupby("nombre")["n"].sum().reset_index().rename(columns={"nombre": "Nombre", "n": "Registros"})
                    st.dataframe(resumen_sl.sort_values("Registros", ascending=False), use_container_width=True, hide_index=True)
                    st.caption("Son registros antiguos capturados con el nombre de la posición. Se pueden ligar a un motor en Catálogo → Ligar Historial Antiguo.")


# =========================================================
# 2. CATÁLOGO DE EQUIPOS
# =========================================================
elif opcion == "Catálogo de Equipos":
    st.title("🏷️ Catálogo General de Activos e Instalación Eléctrica")

    tab1, tab2, tab3, tab4, tab5, tab6 = st.tabs([
        "📋 Lista de Equipos Registrados",
        "➕ Registrar Nuevo Motor / Bomba",
        "🛠️ Modificar / Reubicar Activo",
        "🔄 Reemplazar Motor",
        "🔗 Ligar Historial Antiguo",
        "✏️ Corregir S/N"
    ])

    with tab1:
        df_eq = obtener_equipos()
        if df_eq.empty:
            st.info("No hay equipos en el catálogo.")
        else:
            col_t1, col_t2 = st.columns([3, 1])
            with col_t1:
                st.subheader("📍 Activos Organizados por Ubicación / Área")
            with col_t2:
                # El PDF solo se genera cuando se pide (no en cada recarga)
                if st.button("📄 Generar PDF Catálogo", use_container_width=True):
                    st.session_state["pdf_catalogo"] = generar_pdf_catalogo_general(df_eq).getvalue()
                if st.session_state.get("pdf_catalogo"):
                    st.download_button(
                        "⬇️ Descargar PDF", data=st.session_state["pdf_catalogo"],
                        file_name=f"catalogo_{ahora().strftime('%Y%m%d')}.pdf",
                        mime="application/pdf", use_container_width=True
                    )

            sin_serie = df_eq[df_eq["no_serie"] == ""]["codigo_equipo"].astype(str).tolist()
            if sin_serie:
                st.warning(
                    f"{len(sin_serie)} motor(es) sin S/N: {', '.join(sin_serie)}. "
                    "No se pueden inspeccionar ni llevar historial hasta asignarles su S/N "
                    "(pestaña «Modificar / Reubicar Activo»)."
                )

            df_eq["ubicacion"] = df_eq["ubicacion"].fillna("Sin Ubicación").astype(str).str.strip()
            texto_busq = st.text_input("🔎 Buscar motor", placeholder="S/N, posición (ej. M-28), área o marca…", key="busq_catalogo")
            df_eq = buscar_equipos(df_eq, texto_busq)
            if texto_busq.strip():
                st.caption(f"{len(df_eq)} motor(es) encontrado(s).")
            for ub in sorted(df_eq["ubicacion"].unique()):
                df_grupo = df_eq[df_eq["ubicacion"] == ub]
                with st.expander(f"📍 Área: {ub} ({len(df_grupo)} activos registrados)", expanded=True):
                    st.dataframe(df_grupo, use_container_width=True)

    with tab2:
        st.subheader("Alta de Equipo por Número de Serie")
        with st.form(form_key("form_nuevo_equipo"), clear_on_submit=False):
            st.markdown("##### ⚙️ 1. Placa de Datos del Motor / Bomba")
            c_e1, c_e2 = st.columns(2)
            with c_e1:
                no_serie = st.text_input("Número de Serie (Llave Máster) *", placeholder="Ej. SN-8894021")
                cod_eq = st.text_input("Posición Operativa / Área *", placeholder="Ej. M-16, Pozo-01")
                ubic = st.text_input("Ubicación Física en Planta", placeholder="Ej. Carcamo Vaso Nuevo")
                marca_m = st.text_input("Marca / Modelo", placeholder="Ej. Siemens / WEG")
                frame_m = st.text_input("Armazón / Frame", placeholder="Ej. 326T")
                balero_sup = st.text_input("Balero Superior", placeholder="Ej. 6219 C3")
                balero_inf = st.text_input("Balero Inferior", placeholder="Ej. 7226 2P7A")
                estatus_e = st.selectbox("Estatus Operativo Inicial", ESTATUS_CATALOGO[:4])

            with c_e2:
                pot_hp = st.number_input("Potencia (HP)", value=175.0, step=5.0)
                v_nom = st.number_input("Voltaje Nominal (V)", value=440.0, step=10.0)
                i_nom = st.number_input("Corriente Nominal / FLA (A) *", value=None, step=1.0)
                rpm_e = st.number_input("RPM", value=1750, step=50)
                fs_e = st.number_input("Factor de Servicio (F.S.)", value=1.15, step=0.05)

            st.divider()
            st.markdown("##### ⚡ 2. Protecciones y CCM")
            c_p1, c_p2 = st.columns(2)
            breaker_a = c_p1.number_input("ITM Principal (A)", value=350.0, step=5.0)
            sobrecarga_a = c_p2.number_input("Ajuste Protección / Fusible (A)", value=220.0, step=1.0)

            st.markdown("##### 🔌 3. Alimentación")
            c_c1, c_c2 = st.columns(2)
            calibre_c = c_c1.text_input("Calibre Conductor", value="3/0 AWG")
            material_c = c_c1.selectbox("Material Conductor", ["Cobre (Cu)", "Aluminio (Al)"])
            hilos_fase = c_c2.number_input("Conductores por Fase", value=1, min_value=1, max_value=6)
            dist_m = c_c2.number_input("Distancia a CCM (m)", value=35.0, step=5.0)

            obs_eq = st.text_area("Observaciones Adicionales")

            c_b1, c_b2 = st.columns(2)
            btn_guardar_eq = c_b1.form_submit_button("💾 Guardar en Catálogo", use_container_width=True)
            btn_cancelar_eq = c_b2.form_submit_button("❌ Cancelar", type="secondary", use_container_width=True)

            if btn_cancelar_eq:
                reset_form("form_nuevo_equipo")
                st.rerun()

            if btn_guardar_eq:
                if not no_serie.strip() or not cod_eq.strip():
                    st.error("El Número de Serie y la Posición Operativa son obligatorios.")
                elif i_nom is None or i_nom <= 0:
                    st.error("La Corriente Nominal (FLA) es obligatoria y debe ser mayor a 0.")
                else:
                    q_ins_eq = text("""
                    INSERT INTO catalogo_equipos (
                        codigo_equipo, ubicacion, marca_modelo, no_serie, frame,
                        balero_superior, balero_inferior, potencia_hp, voltaje_nom, corriente_nom, rpm, factor_servicio,
                        estatus, breaker_amp, overload_setting, calibre_cable, material_conductor,
                        conductores_por_fase, distancia_m, observaciones
                    ) VALUES (
                        :cod, :ub, :mm, :ns, :fr, :bsup, :binf, :php, :vnom, :inom, :rpm, :fs,
                        :est, :brk, :ovl, :cal, :mat, :hilos, :dist, :obs
                    );
                    """)
                    try:
                        with engine.begin() as conn:
                            existe = conn.execute(
                                text("SELECT COUNT(*) FROM catalogo_equipos WHERE UPPER(TRIM(no_serie)) = UPPER(TRIM(:ns));"),
                                {"ns": no_serie.strip()}
                            ).scalar()
                            if existe:
                                st.error(f"❌ Ya existe un equipo con S/N {no_serie.strip()}.")
                                st.stop()
                            pos_existe = conn.execute(
                                text("SELECT COUNT(*) FROM catalogo_equipos WHERE UPPER(TRIM(codigo_equipo)) = UPPER(TRIM(:c));"),
                                {"c": cod_eq.strip()}
                            ).scalar()
                            if pos_existe:
                                st.error(f"❌ La posición «{cod_eq.strip()}» ya la tiene otro equipo. "
                                         "Si es un cambio de motor, usa la pestaña «Reemplazar Motor».")
                                st.stop()
                            conn.execute(q_ins_eq, {
                                "cod": cod_eq.strip(), "ub": ubic.strip(), "mm": marca_m.strip(), "ns": no_serie.strip(),
                                "fr": frame_m.strip(), "bsup": balero_sup.strip(), "binf": balero_inf.strip(),
                                "php": pot_hp, "vnom": v_nom, "inom": i_nom, "rpm": rpm_e, "fs": fs_e,
                                "est": estatus_e, "brk": breaker_a, "ovl": sobrecarga_a, "cal": calibre_c.strip(),
                                "mat": material_c, "hilos": hilos_fase, "dist": dist_m, "obs": obs_eq
                            })
                            registrar_movimiento(conn, no_serie.strip(), "Alta", None, cod_eq.strip(), None, ubic.strip(), "Alta en el catálogo")
                        limpiar_cache()
                        reset_form("form_nuevo_equipo")
                        flash(f"✅ Motor con S/N **{no_serie.strip()}** guardado correctamente.")
                        st.rerun()
                    except Exception as e:
                        st.error(f"❌ Error al guardar en base de datos: {e}")

    with tab3:
        df_eq = obtener_equipos()
        if df_eq.empty:
            st.info("No hay activos registrados para editar.")
        else:
            st.subheader("🛠️ Gestor de Activos y Reubicaciones (Por Número de Serie)")

            sn_etiqueta = df_eq["no_serie"].replace("", "⚠️ SIN S/N")
            df_eq["label_gestor"] = "S/N: " + sn_etiqueta + " | Posición Actual: " + df_eq["codigo_equipo"].astype(str).str.strip()
            label_sel = st.selectbox("Selecciona el Activo:", df_eq["label_gestor"].tolist(), key="sel_gestor_sn")

            eq_reg = df_eq[df_eq["label_gestor"] == label_sel].iloc[0]
            target_sn = _s(eq_reg["no_serie"]).strip()
            target_id = int(eq_reg["id"])
            sin_sn = target_sn == ""
            pos_prev = _s(eq_reg.get("codigo_equipo")).strip()

            c_edit, c_del = st.columns(2)

            with c_edit:
                with st.expander("✏️ Editar Ficha o Cambiar de Posición (Reubicar)", expanded=True):
                    with st.form(f"form_edit_sn_{target_id}"):
                        if sin_sn:
                            nuevo_sn_asignado = st.text_input("Número de Serie (S/N) del motor", value="",
                                                              placeholder="Captura el S/N de la placa para activar su trazabilidad")
                            ligar_historial = st.checkbox(
                                f"Ligar a este motor el historial antiguo capturado con el nombre «{pos_prev}»",
                                value=True,
                                help="Las lecturas, eventos, termografías y pruebas guardadas con el nombre de la posición pasan a este S/N."
                            )
                            st.caption("Este motor no tiene S/N. Asígnaselo una sola vez: después ya no se puede cambiar.")
                        else:
                            nuevo_sn_asignado, ligar_historial = "", False
                            st.text_input("Número de Serie (S/N) — identidad del motor", value=target_sn, disabled=True)
                            st.caption("El S/N identifica al motor y su historial le pertenece: no se puede editar ni se mueve a otro motor. Para reubicarlo cambia solo la Posición Operativa.")

                        edit_pos = st.text_input("Posición Operativa / Código (ej. M-29)", value=_s(eq_reg.get("codigo_equipo")))
                        edit_ubic = st.text_input("Ubicación en Planta", value=_s(eq_reg.get("ubicacion")))
                        edit_marca = st.text_input("Marca / Modelo", value=_s(eq_reg.get("marca_modelo")))
                        edit_frame = st.text_input("Armazón / Frame", value=_s(eq_reg.get("frame")))
                        edit_bsup = st.text_input("Balero Superior", value=_s(eq_reg.get("balero_superior")))
                        edit_binf = st.text_input("Balero Inferior", value=_s(eq_reg.get("balero_inferior")))

                        val_est = _s(eq_reg.get("estatus")) or "Operativo"
                        idx_est = ESTATUS_CATALOGO.index(val_est) if val_est in ESTATUS_CATALOGO else 0
                        edit_estatus = st.selectbox("Estatus Operativo", ESTATUS_CATALOGO, index=idx_est)

                        c_eq1, c_eq2 = st.columns(2)
                        edit_pot = c_eq1.number_input("Potencia (HP)", value=_f(eq_reg.get("potencia_hp")))
                        edit_vnom = c_eq2.number_input("Voltaje (V)", value=_f(eq_reg.get("voltaje_nom")))

                        c_eq3, c_eq4 = st.columns(2)
                        edit_inom = c_eq3.number_input("Corriente Nominal (A)", value=_f(eq_reg.get("corriente_nom")))
                        edit_rpm = c_eq4.number_input("RPM", value=int(_f(eq_reg.get("rpm"))))

                        c_eq5, c_eq6, c_eq7 = st.columns(3)
                        edit_fs = c_eq5.number_input("Factor de Servicio", value=_f(eq_reg.get("factor_servicio")), step=0.05)
                        edit_brk = c_eq6.number_input("ITM Principal (A)", value=_f(eq_reg.get("breaker_amp")))
                        edit_ovl = c_eq7.number_input("Ajuste Protección (A)", value=_f(eq_reg.get("overload_setting")))

                        edit_obs = st.text_area("Observaciones Adicionales / Historial de Movimiento", value=_s(eq_reg.get("observaciones")))
                        motivo_mov = st.text_input("Motivo de la reubicación (si cambias posición o ubicación)",
                                                   placeholder="Ej. Reparado: limpieza interna y cambio de baleros; montado en M-29")
                        fecha_mov = st.date_input("Fecha real del movimiento / montaje", value=hoy())

                        c_btn1, c_btn2 = st.columns(2)
                        btn_upd = c_btn1.form_submit_button("💾 Guardar Cambios", use_container_width=True)
                        btn_can = c_btn2.form_submit_button("❌ Cancelar", type="secondary", use_container_width=True)

                        if btn_can:
                            st.rerun()

                        if btn_upd:
                            error_edit = None
                            sn_final = target_sn
                            asignando_sn = sin_sn and nuevo_sn_asignado.strip() != ""
                            if asignando_sn:
                                sn_final = nuevo_sn_asignado.strip()

                            if not edit_pos.strip():
                                error_edit = "La Posición Operativa es obligatoria."
                            else:
                                try:
                                    with engine.connect() as conn:
                                        if edit_pos.strip() != pos_prev:
                                            pos_ocupada = conn.execute(
                                                text("SELECT COUNT(*) FROM catalogo_equipos WHERE UPPER(TRIM(codigo_equipo)) = UPPER(TRIM(:c)) AND id <> :id;"),
                                                {"c": edit_pos.strip(), "id": target_id}
                                            ).scalar()
                                            if pos_ocupada:
                                                error_edit = (f"La posición «{edit_pos.strip()}» ya la tiene otro equipo. "
                                                              "Si es un cambio de motor, usa la pestaña «Reemplazar Motor».")
                                        if not error_edit and asignando_sn:
                                            sn_dup = conn.execute(
                                                text("SELECT COUNT(*) FROM catalogo_equipos WHERE UPPER(TRIM(no_serie)) = UPPER(TRIM(:n)) AND id <> :id;"),
                                                {"n": sn_final, "id": target_id}
                                            ).scalar()
                                            if sn_dup:
                                                error_edit = f"Ya existe otro motor con el S/N {sn_final}."
                                except Exception as e:
                                    error_edit = f"No se pudo validar los datos: {e}"

                            if error_edit:
                                st.error(error_edit)
                            else:
                                q_upd_eq = text(f"""
                                UPDATE catalogo_equipos SET
                                    {"no_serie = :nuevo_sn," if asignando_sn else ""}
                                    codigo_equipo = :cod, ubicacion = :ub,
                                    marca_modelo = :mm, frame = :fr, balero_superior = :bsup, balero_inferior = :binf,
                                    potencia_hp = :php, voltaje_nom = :vnom, corriente_nom = :inom, rpm = :rpm,
                                    factor_servicio = :fs, breaker_amp = :brk, overload_setting = :ovl,
                                    estatus = :est, observaciones = :obs
                                WHERE id = :id;
                                """)
                                try:
                                    params_upd = {
                                        "cod": edit_pos.strip(), "ub": edit_ubic.strip(),
                                        "mm": edit_marca.strip(), "fr": edit_frame.strip(),
                                        "bsup": edit_bsup.strip(), "binf": edit_binf.strip(),
                                        "php": edit_pot, "vnom": edit_vnom, "inom": edit_inom, "rpm": edit_rpm,
                                        "fs": edit_fs if edit_fs > 0 else None, "brk": edit_brk, "ovl": edit_ovl,
                                        "est": edit_estatus, "obs": edit_obs, "id": target_id
                                    }
                                    if asignando_sn:
                                        params_upd["nuevo_sn"] = sn_final
                                    with engine.begin() as conn:
                                        conn.execute(q_upd_eq, params_upd)
                                        ubic_prev = _s(eq_reg.get("ubicacion")).strip()

                                        # Motor que recibe su primer S/N: el historial antiguo (capturado con el nombre de la posición) se liga a él
                                        if asignando_sn and ligar_historial:
                                            for tabla, col in [
                                                ("inspecciones_bombas", "equipo"),
                                                ("registro_eventos", "equipo"),
                                                ("inspecciones_termograficas", "equipo_id"),
                                                ("pruebas_aislamiento", "equipo"),
                                            ]:
                                                conn.execute(
                                                    text(f"UPDATE {tabla} SET {col} = :sn WHERE TRIM({col}) = TRIM(:pos);"),
                                                    {"sn": sn_final, "pos": pos_prev}
                                                )
                                        fh_mov = datetime.combine(fecha_mov, ahora().time())
                                        if asignando_sn:
                                            registrar_movimiento(conn, sn_final, "Asignación de S/N", pos_prev, edit_pos.strip(),
                                                                 ubic_prev, edit_ubic.strip(), "Primer registro con S/N", fh_mov)
                                        elif sn_final and (edit_pos.strip() != pos_prev or edit_ubic.strip() != ubic_prev):
                                            registrar_movimiento(
                                                conn, sn_final, "Reubicación", pos_prev, edit_pos.strip(),
                                                ubic_prev, edit_ubic.strip(), motivo_mov.strip(), fh_mov
                                            )
                                    limpiar_cache()
                                    etiqueta_sn = f"S/N **{sn_final}**" if sn_final else f"**{edit_pos.strip()}** (aún sin S/N)"
                                    flash(f"✅ Motor {etiqueta_sn} actualizado (posición: **{edit_pos.strip()}**).")
                                    st.rerun()
                                except Exception as e:
                                    st.error(f"❌ Error al actualizar en BD: {e}")

            with c_del:
                with st.expander("🗑️ Dar de baja / Eliminar Activo", expanded=True):
                    st.write(f"**Posición Actual:** {_s(eq_reg.get('codigo_equipo'))}")
                    st.write(f"**Ubicación:** {_s(eq_reg.get('ubicacion'))}")

                    st.caption("Dar de baja conserva el historial del motor y lo oculta de las listas de captura.")
                    if st.button("📦 Dar de baja (conserva historial)", key=f"baja_{target_id}"):
                        try:
                            nota = f"[{ahora().strftime('%d/%m/%Y')} - {st.session_state.get('usuario_actual', 'Sistema')}] Dado de baja."
                            with engine.begin() as conn:
                                conn.execute(
                                    text("UPDATE catalogo_equipos SET estatus = 'Baja', observaciones = TRIM(COALESCE(observaciones, '') || E'\\n' || :nota) WHERE id = :id;"),
                                    {"nota": nota, "id": target_id}
                                )
                                if target_sn:
                                    registrar_movimiento(
                                        conn, target_sn, "Baja", _s(eq_reg.get("codigo_equipo")), None,
                                        _s(eq_reg.get("ubicacion")), None, "Dado de baja"
                                    )
                            limpiar_cache()
                            flash(f"📦 Motor {('S/N **' + target_sn + '**') if target_sn else '**' + pos_prev + '** (sin S/N)'} dado de baja.")
                            st.rerun()
                        except Exception as e:
                            st.error(f"❌ Error al dar de baja: {e}")

                    st.divider()
                    if not es_admin():
                        st.info("Solo un administrador puede eliminar activos definitivamente.")
                    else:
                        try:
                            with engine.connect() as conn:
                                n_hist = contar_historial(conn, target_sn)
                        except Exception:
                            n_hist = -1

                        if n_hist != 0:
                            st.warning(
                                f"Este motor tiene {n_hist if n_hist > 0 else 'posibles'} registros de historial. "
                                "Para no dejarlos huérfanos, usa «Dar de baja»."
                            )
                        else:
                            st.warning(f"⚠️ ¿Eliminar permanentemente el S/N **{target_sn}**?")
                            if st.button("❌ Confirmar Eliminación", key=f"del_sn_{target_id}"):
                                try:
                                    with engine.begin() as conn:
                                        conn.execute(text("DELETE FROM movimientos_equipo WHERE TRIM(no_serie) = TRIM(:s);"), {"s": target_sn})
                                        conn.execute(text("DELETE FROM catalogo_equipos WHERE id = :id;"), {"id": target_id})
                                    limpiar_cache()
                                    flash(f"🗑️ Motor S/N **{target_sn}** eliminado del catálogo.")
                                    st.rerun()
                                except Exception as e:
                                    st.error(f"❌ Error al eliminar: {e}")

    with tab4:
        st.subheader("🔄 Reemplazo de motor en una posición")
        st.caption(
            "El historial pertenece al S/N del motor. Al reemplazar, el motor retirado conserva todo su historial "
            "y el motor nuevo toma el nombre de la posición e inicia el suyo desde cero."
        )
        df_rep_todos = obtener_equipos()
        df_rep_act = equipos_seleccionables(df_rep_todos)

        if df_rep_act.empty:
            st.info("No hay motores activos para reemplazar.")
        else:
            st.markdown("##### 1. Motor que se retira (dañado)")
            sn_viejo, pos_vieja = selector_equipo_por_serie(df_rep_act, key_widget="sel_reemplazo_viejo")
            viejo = df_rep_act[df_rep_act["no_serie"].astype(str).str.strip() == sn_viejo].iloc[0]
            id_viejo = int(viejo["id"])
            ubic_vieja = _s(viejo.get("ubicacion")).strip()

            modo_rep = st.radio(
                "El motor que entra a esta posición es:",
                ["Motor nuevo (alta en el catálogo)", "Motor ya registrado (p. ej. reparado y reinstalado)"],
                horizontal=True, key="modo_reemplazo"
            )
            es_nuevo = modo_rep.startswith("Motor nuevo")

            if es_nuevo:
                with st.form(form_key("form_reemplazo") + f"_{id_viejo}", clear_on_submit=False):
                    st.markdown(f"##### 2. Motor nuevo que toma el nombre **{pos_vieja}**")
                    c_r1, c_r2 = st.columns(2)
                    with c_r1:
                        nuevo_sn_rep = st.text_input("S/N del motor nuevo *", placeholder="Número de serie de la placa")
                        fecha_rep = st.date_input("Fecha del reemplazo", value=hoy())
                        marca_rep = st.text_input("Marca / Modelo", value=_s(viejo.get("marca_modelo")))
                        frame_rep = st.text_input("Armazón / Frame", value=_s(viejo.get("frame")))
                        bsup_rep = st.text_input("Balero Superior", value=_s(viejo.get("balero_superior")))
                        binf_rep = st.text_input("Balero Inferior", value=_s(viejo.get("balero_inferior")))
                        estatus_nuevo = st.selectbox("Estatus del motor nuevo", ["Operativo", "Standby", "En Mantenimiento"])
                    with c_r2:
                        hp_rep = st.number_input("Potencia (HP)", value=_f(viejo.get("potencia_hp")), step=5.0)
                        vnom_rep = st.number_input("Voltaje Nominal (V)", value=_f(viejo.get("voltaje_nom")) or 440.0, step=10.0)
                        fla_rep = st.number_input("Corriente Nominal / FLA (A) *", value=None, step=1.0,
                                                  help="Dato de la placa del motor nuevo.")
                        rpm_rep = st.number_input("RPM", value=int(_f(viejo.get("rpm")) or 1750), step=50)
                        fs_rep = st.number_input("Factor de Servicio (F.S.)", value=_f(viejo.get("factor_servicio")) or 1.15, step=0.05)

                    st.caption("Protecciones y alimentación (ITM, ajuste, cable, distancia) pertenecen a la posición: se conservan del motor retirado.")

                    st.markdown("##### 3. Destino del motor retirado")
                    c_d1, c_d2, c_d3 = st.columns(3)
                    destino_viejo = c_d1.selectbox("Estatus del motor retirado", ["Baja", "En Mantenimiento", "Standby"],
                                                   help="«Baja»: desechado. «En Mantenimiento»: va a reparación. «Standby»: queda de reserva.")
                    nombre_viejo = c_d2.text_input("Nuevo nombre del motor retirado", value=f"RETIRADO {pos_vieja}")
                    ubic_viejo_nueva = c_d3.text_input("Ubicación del motor retirado", value="Taller / Almacén")

                    motivo_rep = st.text_area("Motivo del reemplazo / falla *", placeholder="Ej. Devanado quemado, balero colapsado...")
                    cerrar_eventos = st.checkbox("Cerrar como «Resuelto» los eventos abiertos del motor retirado")

                    btn_reemplazar = st.form_submit_button("🔄 Confirmar Reemplazo", use_container_width=True)

                    if btn_reemplazar:
                        nuevo_sn_rep = nuevo_sn_rep.strip()
                        error_rep = None
                        if not nuevo_sn_rep:
                            error_rep = "El S/N del motor nuevo es obligatorio."
                        elif nuevo_sn_rep.upper() == sn_viejo.upper():
                            error_rep = "El motor nuevo no puede tener el mismo S/N que el retirado."
                        elif fla_rep is None or fla_rep <= 0:
                            error_rep = "La Corriente Nominal (FLA) del motor nuevo es obligatoria."
                        elif not motivo_rep.strip():
                            error_rep = "Escribe el motivo del reemplazo."
                        elif not nombre_viejo.strip() or nombre_viejo.strip().upper() == pos_vieja.upper():
                            error_rep = "El motor retirado debe quedar con un nombre distinto al de la posición."

                        if not error_rep:
                            try:
                                with engine.connect() as conn:
                                    ya_existe = conn.execute(
                                        text("SELECT COUNT(*) FROM catalogo_equipos WHERE UPPER(TRIM(no_serie)) = UPPER(TRIM(:n));"),
                                        {"n": nuevo_sn_rep}
                                    ).scalar()
                                if ya_existe:
                                    error_rep = (f"Ya existe un motor con S/N {nuevo_sn_rep}. Si ese motor ya está en el catálogo, "
                                                 "elige arriba la opción «Motor ya registrado» en lugar de darlo de alta.")
                                else:
                                    with engine.connect() as conn:
                                        nombre_ocupado = conn.execute(
                                            text("SELECT COUNT(*) FROM catalogo_equipos WHERE UPPER(TRIM(codigo_equipo)) = UPPER(TRIM(:c)) AND id <> :id;"),
                                            {"c": nombre_viejo.strip(), "id": id_viejo}
                                        ).scalar()
                                    if nombre_ocupado:
                                        error_rep = f"El nombre «{nombre_viejo.strip()}» ya lo usa otro equipo. Elige otro nombre para el motor retirado."
                            except Exception as e:
                                error_rep = f"No se pudo verificar el S/N: {e}"

                        if error_rep:
                            st.error(error_rep)
                        else:
                            fh_rep = datetime.combine(fecha_rep, ahora().time())
                            nota_fecha = fecha_rep.strftime("%d/%m/%Y")
                            usuario_rep = st.session_state.get("usuario_actual", "Sistema")
                            try:
                                with engine.begin() as conn:
                                    # 1) Motor retirado: conserva su S/N e historial, cambia de nombre/destino
                                    conn.execute(
                                        text("""
                                            UPDATE catalogo_equipos SET
                                                codigo_equipo = :nom, ubicacion = :ub, estatus = :est,
                                                observaciones = TRIM(COALESCE(observaciones, '') || E'\\n' || :nota)
                                            WHERE id = :id;
                                        """),
                                        {
                                            "nom": nombre_viejo.strip(), "ub": ubic_viejo_nueva.strip(), "est": destino_viejo,
                                            "nota": f"[{nota_fecha} - {usuario_rep}] Retirado de {pos_vieja} (reemplazado por S/N {nuevo_sn_rep}). Motivo: {motivo_rep.strip()}",
                                            "id": id_viejo
                                        }
                                    )
                                    # 2) Motor nuevo: toma el nombre de la posición y empieza historial limpio
                                    conn.execute(
                                        text("""
                                            INSERT INTO catalogo_equipos (
                                                codigo_equipo, ubicacion, marca_modelo, no_serie, frame,
                                                balero_superior, balero_inferior, potencia_hp, voltaje_nom, corriente_nom, rpm, factor_servicio,
                                                estatus, breaker_amp, overload_setting, calibre_cable, material_conductor,
                                                conductores_por_fase, distancia_m, observaciones
                                            ) VALUES (
                                                :cod, :ub, :mm, :ns, :fr, :bsup, :binf, :php, :vnom, :inom, :rpm, :fs,
                                                :est, :brk, :ovl, :cal, :mat, :hilos, :dist, :obs
                                            );
                                        """),
                                        {
                                            "cod": pos_vieja, "ub": ubic_vieja, "mm": marca_rep.strip(), "ns": nuevo_sn_rep,
                                            "fr": frame_rep.strip(), "bsup": bsup_rep.strip(), "binf": binf_rep.strip(),
                                            "php": hp_rep, "vnom": vnom_rep, "inom": fla_rep, "rpm": rpm_rep, "fs": fs_rep,
                                            "est": estatus_nuevo,
                                            "brk": _f(viejo.get("breaker_amp"), None), "ovl": _f(viejo.get("overload_setting"), None),
                                            "cal": _s(viejo.get("calibre_cable")), "mat": _s(viejo.get("material_conductor")),
                                            "hilos": int(_f(viejo.get("conductores_por_fase"), 1) or 1),
                                            "dist": _f(viejo.get("distancia_m"), None),
                                            "obs": f"[{nota_fecha} - {usuario_rep}] Instalado en {pos_vieja} en reemplazo del S/N {sn_viejo}."
                                        }
                                    )
                                    # 3) Trazabilidad: un movimiento por motor
                                    registrar_movimiento(
                                        conn, sn_viejo, "Retiro (reemplazo)", pos_vieja, nombre_viejo.strip(),
                                        ubic_vieja, ubic_viejo_nueva.strip(),
                                        f"Reemplazado por S/N {nuevo_sn_rep}. {motivo_rep.strip()}", fh_rep
                                    )
                                    registrar_movimiento(
                                        conn, nuevo_sn_rep, "Instalación (reemplazo)", None, pos_vieja,
                                        None, ubic_vieja, f"Reemplaza al S/N {sn_viejo}. {motivo_rep.strip()}", fh_rep
                                    )
                                    # 4) Opcional: cerrar eventos abiertos del motor retirado
                                    if cerrar_eventos:
                                        conn.execute(
                                            text("""
                                                UPDATE registro_eventos SET estatus = 'Resuelto',
                                                    accion_tomada = TRIM(COALESCE(accion_tomada, '') || E'\\n' || :nota)
                                                WHERE TRIM(equipo) = TRIM(:sn) AND estatus IN ('Abierto', 'En Revisión');
                                            """),
                                            {"sn": sn_viejo, "nota": f"[{nota_fecha} - {usuario_rep}]: Cerrado por reemplazo del motor (nuevo S/N {nuevo_sn_rep})."}
                                        )
                                limpiar_cache()
                                reset_form("form_reemplazo")
                                flash(f"✅ Reemplazo registrado: S/N **{nuevo_sn_rep}** ahora es **{pos_vieja}**. "
                                      f"El S/N **{sn_viejo}** conserva su historial como «{nombre_viejo.strip()}».")
                                st.rerun()
                            except Exception as e:
                                st.error(f"❌ Error al registrar el reemplazo: {e}")
            else:
                df_candidatos = df_rep_todos[(df_rep_todos["no_serie"] != "") & (df_rep_todos["id"] != id_viejo)]
                if df_candidatos.empty:
                    st.info("No hay otros motores con S/N en el catálogo para reinstalar.")
                else:
                    st.markdown(f"##### 2. Motor registrado que entra a **{pos_vieja}**")
                    sn_entra, pos_entra_prev = selector_equipo_por_serie(df_candidatos, key_widget="sel_reinstala_motor")
                    entra = df_candidatos[df_candidatos["no_serie"] == sn_entra].iloc[0]
                    id_entra = int(entra["id"])
                    ubic_entra_prev = _s(entra.get("ubicacion")).strip()

                    with st.form(form_key("form_reinstalacion") + f"_{id_viejo}_{id_entra}", clear_on_submit=False):
                        st.caption(
                            f"El motor S/N {sn_entra} conserva todo su historial y toma el nombre **{pos_vieja}**. "
                            "Protecciones y alimentación (ITM, ajuste, cable, distancia) pertenecen a la posición y se le aplican."
                        )
                        c_i1, c_i2 = st.columns(2)
                        with c_i1:
                            fecha_rei = st.date_input("Fecha real del montaje", value=hoy())
                            bsup_rei = st.text_input("Balero Superior (actual)", value=_s(entra.get("balero_superior")))
                            binf_rei = st.text_input("Balero Inferior (actual)", value=_s(entra.get("balero_inferior")))
                        with c_i2:
                            estatus_entra = st.selectbox("Estatus del motor que entra", ["Operativo", "Standby", "En Mantenimiento"])
                            motivo_rei = st.text_area(
                                "Trabajo realizado / motivo *",
                                placeholder="Ej. Reparado: limpieza interna y cambio de baleros. Montado en sustitución del motor dañado."
                            )

                        st.markdown("##### 3. Destino del motor que se retira")
                        c_d1, c_d2, c_d3 = st.columns(3)
                        destino_viejo_r = c_d1.selectbox("Estatus del motor retirado", ["Baja", "En Mantenimiento", "Standby"],
                                                         help="«Baja»: desechado. «En Mantenimiento»: va a reparación. «Standby»: queda de reserva.")
                        nombre_viejo_r = c_d2.text_input("Nuevo nombre del motor retirado", value=f"RETIRADO {pos_vieja}")
                        ubic_viejo_r = c_d3.text_input("Ubicación del motor retirado", value="Taller / Almacén")
                        cerrar_eventos_r = st.checkbox("Cerrar como «Resuelto» los eventos abiertos del motor retirado")

                        btn_reinstalar = st.form_submit_button("🔄 Confirmar Reinstalación", use_container_width=True)

                        if btn_reinstalar:
                            error_rei = None
                            if not motivo_rei.strip():
                                error_rei = "Escribe el trabajo realizado / motivo."
                            elif not nombre_viejo_r.strip() or nombre_viejo_r.strip().upper() == pos_vieja.upper():
                                error_rei = "El motor retirado debe quedar con un nombre distinto al de la posición."
                            else:
                                try:
                                    with engine.connect() as conn:
                                        nombre_ocupado_r = conn.execute(
                                            text("SELECT COUNT(*) FROM catalogo_equipos WHERE UPPER(TRIM(codigo_equipo)) = UPPER(TRIM(:c)) AND id <> :id;"),
                                            {"c": nombre_viejo_r.strip(), "id": id_viejo}
                                        ).scalar()
                                    if nombre_ocupado_r:
                                        error_rei = f"El nombre «{nombre_viejo_r.strip()}» ya lo usa otro equipo. Elige otro nombre para el motor retirado."
                                except Exception as e:
                                    error_rei = f"No se pudo validar el nombre: {e}"

                            if error_rei:
                                st.error(error_rei)
                            else:
                                fh_rei = datetime.combine(fecha_rei, ahora().time())
                                nota_fecha_r = fecha_rei.strftime("%d/%m/%Y")
                                usuario_rei = st.session_state.get("usuario_actual", "Sistema")
                                try:
                                    with engine.begin() as conn:
                                        # 1) Se libera el nombre: el motor retirado se renombra primero (el nombre de posición es único)
                                        conn.execute(
                                            text("""
                                                UPDATE catalogo_equipos SET
                                                    codigo_equipo = :nom, ubicacion = :ub, estatus = :est,
                                                    observaciones = TRIM(COALESCE(observaciones, '') || E'\\n' || :nota)
                                                WHERE id = :id;
                                            """),
                                            {
                                                "nom": nombre_viejo_r.strip(), "ub": ubic_viejo_r.strip(), "est": destino_viejo_r,
                                                "nota": f"[{nota_fecha_r} - {usuario_rei}] Retirado de {pos_vieja} (sustituido por S/N {sn_entra}). {motivo_rei.strip()}",
                                                "id": id_viejo
                                            }
                                        )
                                        # 2) El motor registrado toma el nombre de la posición (conserva S/N e historial)
                                        conn.execute(
                                            text("""
                                                UPDATE catalogo_equipos SET
                                                    codigo_equipo = :cod, ubicacion = :ub, estatus = :est,
                                                    balero_superior = :bsup, balero_inferior = :binf,
                                                    breaker_amp = :brk, overload_setting = :ovl, calibre_cable = :cal,
                                                    material_conductor = :mat, conductores_por_fase = :hilos, distancia_m = :dist,
                                                    observaciones = TRIM(COALESCE(observaciones, '') || E'\\n' || :nota)
                                                WHERE id = :id;
                                            """),
                                            {
                                                "cod": pos_vieja, "ub": ubic_vieja, "est": estatus_entra,
                                                "bsup": bsup_rei.strip(), "binf": binf_rei.strip(),
                                                "brk": _f(viejo.get("breaker_amp"), None), "ovl": _f(viejo.get("overload_setting"), None),
                                                "cal": _s(viejo.get("calibre_cable")), "mat": _s(viejo.get("material_conductor")),
                                                "hilos": int(_f(viejo.get("conductores_por_fase"), 1) or 1),
                                                "dist": _f(viejo.get("distancia_m"), None),
                                                "nota": f"[{nota_fecha_r} - {usuario_rei}] Montado en {pos_vieja} (antes: {pos_entra_prev}) en sustitución del S/N {sn_viejo}. {motivo_rei.strip()}",
                                                "id": id_entra
                                            }
                                        )
                                        # 3) Trazabilidad: un movimiento por motor
                                        registrar_movimiento(
                                            conn, sn_viejo, "Retiro (reemplazo)", pos_vieja, nombre_viejo_r.strip(),
                                            ubic_vieja, ubic_viejo_r.strip(),
                                            f"Sustituido por S/N {sn_entra}. {motivo_rei.strip()}", fh_rei
                                        )
                                        registrar_movimiento(
                                            conn, sn_entra, "Reinstalación (reemplazo)", pos_entra_prev, pos_vieja,
                                            ubic_entra_prev, ubic_vieja,
                                            f"Sustituye al S/N {sn_viejo}. {motivo_rei.strip()}", fh_rei
                                        )
                                        # 4) Opcional: cerrar eventos abiertos del motor retirado
                                        if cerrar_eventos_r:
                                            conn.execute(
                                                text("""
                                                    UPDATE registro_eventos SET estatus = 'Resuelto',
                                                        accion_tomada = TRIM(COALESCE(accion_tomada, '') || E'\\n' || :nota)
                                                    WHERE TRIM(equipo) = TRIM(:sn) AND estatus IN ('Abierto', 'En Revisión');
                                                """),
                                                {"sn": sn_viejo, "nota": f"[{nota_fecha_r} - {usuario_rei}]: Cerrado por sustitución del motor (S/N {sn_entra} instalado)."}
                                            )
                                    limpiar_cache()
                                    reset_form("form_reinstalacion")
                                    flash(f"✅ Reinstalación registrada: S/N **{sn_entra}** ahora es **{pos_vieja}**. "
                                          f"El S/N **{sn_viejo}** conserva su historial como «{nombre_viejo_r.strip()}».")
                                    st.rerun()
                                except Exception as e:
                                    st.error(f"❌ Error al registrar la reinstalación: {e}")

        # --- Trayectoria / hoja de vida de cualquier motor (incluye dados de baja) ---
        st.markdown("---")
        st.subheader("📜 Trayectoria y hoja de vida de un motor (por S/N)")
        if df_rep_todos.empty:
            st.info("No hay motores en el catálogo.")
        else:
            sn_tray, _p = selector_equipo_por_serie(df_rep_todos, key_widget="sel_trayectoria")
            df_mov_all = obtener_movimientos()
            df_mov_sn = df_mov_all[df_mov_all["no_serie"].astype(str).str.strip() == sn_tray] if not df_mov_all.empty else df_mov_all
            try:
                with engine.connect() as conn:
                    n_reg = contar_historial(conn, sn_tray)
                st.caption(f"Registros de historial ligados a este S/N (inspecciones, eventos, termografías y aislamiento): **{n_reg}**")
            except Exception:
                pass

            # --- Hoja de vida en PDF ---
            if not sn_tray:
                st.warning("Este motor no tiene S/N: asígnaselo en «Modificar / Reubicar Activo» para llevar su historial y generar su hoja de vida.")
            else:
                col_hv1, col_hv2 = st.columns(2)
                clave_pdf = f"pdf_hv_{sn_tray}"
                if col_hv1.button("📄 Generar hoja de vida (PDF)", key=f"btn_hv_{sn_tray}", use_container_width=True):
                    try:
                        motor_hv = df_rep_todos[df_rep_todos["no_serie"] == sn_tray].iloc[0]
                        st.session_state[clave_pdf] = generar_pdf_hoja_vida(
                            motor_hv,
                            filtrar_por_sn(df_mov_all, "no_serie", sn_tray),
                            filtrar_por_sn(obtener_eventos(), "equipo", sn_tray),
                            filtrar_por_sn(obtener_datos(), "equipo", sn_tray),
                            filtrar_por_sn(obtener_pruebas_aislamiento(), "equipo", sn_tray),
                            filtrar_por_sn(obtener_termografias(), "equipo_id", sn_tray),
                        ).getvalue()
                    except Exception as e:
                        st.error(f"❌ No se pudo generar la hoja de vida: {e}")
                if st.session_state.get(clave_pdf):
                    nombre_seguro = "".join(ch if ch.isalnum() or ch in "-_" else "_" for ch in sn_tray)
                    col_hv2.download_button(
                        "⬇️ Descargar hoja de vida", data=st.session_state[clave_pdf],
                        file_name=f"hoja_vida_{nombre_seguro}_{ahora().strftime('%Y%m%d')}.pdf",
                        mime="application/pdf", use_container_width=True
                    )
            if df_mov_sn.empty:
                st.info("Este motor aún no tiene movimientos registrados (posición única desde el alta).")
            else:
                st.dataframe(
                    df_mov_sn.drop(columns=["id", "no_serie"]).rename(columns={
                        "fecha_hora": "Fecha", "tipo_movimiento": "Movimiento",
                        "posicion_anterior": "Posición anterior", "posicion_nueva": "Posición nueva",
                        "ubicacion_anterior": "Ubicación anterior", "ubicacion_nueva": "Ubicación nueva",
                        "motivo": "Motivo", "realizado_por": "Registró"
                    }),
                    use_container_width=True
                )

            # --- Admin: corregir la fecha de un movimiento o agregar uno pasado (solo bitácora, no toca el catálogo) ---
            if es_admin():
                with st.expander("🛠️ Corregir o agregar movimientos de este motor (admin)"):
                    st.caption(
                        "Solo modifica la bitácora de movimientos; no cambia el catálogo. "
                        "Sirve para dejar la fecha real de un cambio que se capturó tarde."
                    )
                    TIPOS_MOV = ["Instalación", "Reubicación", "Retiro", "Alta", "Baja", "Instalación (reemplazo)",
                                 "Reinstalación (reemplazo)", "Retiro (reemplazo)", "Otro"]
                    modo_mov = st.radio("Acción:", ["Corregir un movimiento existente", "Agregar un movimiento pasado"],
                                        horizontal=True, key=f"modo_mov_{sn_tray}")

                    if modo_mov.startswith("Corregir"):
                        if df_mov_sn.empty:
                            st.info("Este motor no tiene movimientos para corregir.")
                        else:
                            opciones_mov = {}
                            for _, mv in df_mov_sn.iterrows():
                                etq_mv = (f"#{int(mv['id'])} | {pd.to_datetime(mv['fecha_hora']).strftime('%d/%m/%Y %H:%M')} | "
                                          f"{_s(mv['tipo_movimiento'])} | {_s(mv['posicion_anterior']) or '—'} → {_s(mv['posicion_nueva']) or '—'}")
                                opciones_mov[etq_mv] = int(mv["id"])
                            etq_sel = st.selectbox("Movimiento:", list(opciones_mov.keys()), key=f"sel_mov_{sn_tray}")
                            id_mov = opciones_mov[etq_sel]
                            mv = df_mov_sn[df_mov_sn["id"] == id_mov].iloc[0]
                            fh_mv = pd.to_datetime(mv["fecha_hora"]).to_pydatetime()

                            with st.form(f"form_edit_mov_{id_mov}"):
                                c_m1, c_m2 = st.columns(2)
                                f_mv = c_m1.date_input("Fecha", value=fh_mv.date())
                                h_mv = c_m2.time_input("Hora", value=fh_mv.time())
                                tipo_mv = st.text_input("Tipo de movimiento", value=_s(mv["tipo_movimiento"]))
                                c_m3, c_m4 = st.columns(2)
                                pa_mv = c_m3.text_input("Posición anterior", value=_s(mv["posicion_anterior"]))
                                pn_mv = c_m4.text_input("Posición nueva", value=_s(mv["posicion_nueva"]))
                                ua_mv = c_m3.text_input("Ubicación anterior", value=_s(mv["ubicacion_anterior"]))
                                un_mv = c_m4.text_input("Ubicación nueva", value=_s(mv["ubicacion_nueva"]))
                                mot_mv = st.text_area("Motivo", value=_s(mv["motivo"]))
                                confirmar_borrar_mv = st.checkbox("Confirmo que quiero ELIMINAR este movimiento (solo para el botón de eliminar)")
                                b_m1, b_m2 = st.columns(2)
                                guardar_mv = b_m1.form_submit_button("💾 Guardar corrección", use_container_width=True)
                                borrar_mv = b_m2.form_submit_button("🗑️ Eliminar movimiento", use_container_width=True)

                                if guardar_mv:
                                    try:
                                        with engine.begin() as conn:
                                            conn.execute(
                                                text("""
                                                    UPDATE movimientos_equipo SET
                                                        fecha_hora = :fh, tipo_movimiento = :t,
                                                        posicion_anterior = :pa, posicion_nueva = :pn,
                                                        ubicacion_anterior = :ua, ubicacion_nueva = :un, motivo = :mot
                                                    WHERE id = :id AND TRIM(no_serie) = TRIM(:sn);
                                                """),
                                                {
                                                    "fh": datetime.combine(f_mv, h_mv), "t": tipo_mv.strip() or None,
                                                    "pa": pa_mv.strip() or None, "pn": pn_mv.strip() or None,
                                                    "ua": ua_mv.strip() or None, "un": un_mv.strip() or None,
                                                    "mot": mot_mv.strip() or None, "id": id_mov, "sn": sn_tray
                                                }
                                            )
                                        limpiar_cache()
                                        flash(f"✅ Movimiento #{id_mov} corregido.")
                                        st.rerun()
                                    except Exception as e:
                                        st.error(f"❌ Error al corregir el movimiento: {e}")

                                if borrar_mv:
                                    if not confirmar_borrar_mv:
                                        st.warning("Marca la casilla de confirmación para eliminar el movimiento.")
                                    else:
                                        try:
                                            with engine.begin() as conn:
                                                conn.execute(
                                                    text("DELETE FROM movimientos_equipo WHERE id = :id AND TRIM(no_serie) = TRIM(:sn);"),
                                                    {"id": id_mov, "sn": sn_tray}
                                                )
                                            limpiar_cache()
                                            flash(f"🗑️ Movimiento #{id_mov} eliminado.")
                                            st.rerun()
                                        except Exception as e:
                                            st.error(f"❌ Error al eliminar el movimiento: {e}")
                    else:
                        with st.form(form_key("form_add_mov") + f"_{sn_tray}"):
                            c_a1, c_a2 = st.columns(2)
                            f_add = c_a1.date_input("Fecha del movimiento", value=hoy())
                            h_add = c_a2.time_input("Hora", value=ahora().time())
                            tipo_add = st.selectbox("Tipo de movimiento", TIPOS_MOV)
                            c_a3, c_a4 = st.columns(2)
                            pa_add = c_a3.text_input("Posición anterior (vacío si no aplica)")
                            pn_add = c_a4.text_input("Posición nueva")
                            ua_add = c_a3.text_input("Ubicación anterior")
                            un_add = c_a4.text_input("Ubicación nueva")
                            mot_add = st.text_area("Motivo *", placeholder="Ej. Montado en M-29 sin alimentación: solo se conectó la calefacción")
                            if st.form_submit_button("➕ Agregar movimiento", use_container_width=True):
                                if not mot_add.strip():
                                    st.error("Escribe el motivo del movimiento.")
                                elif not pn_add.strip() and not pa_add.strip():
                                    st.error("Captura al menos la posición anterior o la nueva.")
                                else:
                                    try:
                                        with engine.begin() as conn:
                                            registrar_movimiento(
                                                conn, sn_tray, tipo_add, pa_add.strip(), pn_add.strip(),
                                                ua_add.strip(), un_add.strip(), mot_add.strip(),
                                                datetime.combine(f_add, h_add)
                                            )
                                        limpiar_cache()
                                        reset_form("form_add_mov")
                                        flash(f"✅ Movimiento agregado al S/N {sn_tray}.")
                                        st.rerun()
                                    except Exception as e:
                                        st.error(f"❌ Error al agregar el movimiento: {e}")


    with tab5:
        st.subheader("🔗 Ligar historial antiguo a un motor (por S/N)")
        st.caption(
            "Algunos registros antiguos se capturaron con el nombre de la posición (ej. «M-29») en lugar del S/N. "
            "Aquí decides a qué motor pertenece cada uno, con un rango de fechas por si la posición tuvo más de un motor."
        )
        if not es_admin():
            st.info("Solo un administrador puede reasignar historial.")
        else:
            df_cat5 = obtener_equipos()
            sns_cat5 = set(df_cat5["no_serie"].str.upper()) - {""} if not df_cat5.empty else set()

            TABLAS_HIST = [
                ("Inspecciones eléctricas", "inspecciones_bombas", "equipo", "fecha"),
                ("Eventos", "registro_eventos", "equipo", "CAST(fecha_hora AS DATE)"),
                ("Termografías", "inspecciones_termograficas", "equipo_id", "fecha_inspeccion"),
                ("Pruebas de aislamiento", "pruebas_aislamiento", "equipo", "CAST(fecha_hora AS DATE)"),
            ]

            try:
                partes = [
                    f"SELECT TRIM({col}) AS nombre, '{etq}' AS tabla, COUNT(*) AS n, MIN({fcol}) AS f_min, MAX({fcol}) AS f_max "
                    f"FROM {tabla} WHERE {col} IS NOT NULL AND TRIM({col}) <> '' GROUP BY TRIM({col})"
                    for etq, tabla, col, fcol in TABLAS_HIST
                ]
                with engine.connect() as conn:
                    df_legacy = pd.read_sql(text(" UNION ALL ".join(partes)), conn)
            except Exception as e:
                df_legacy = pd.DataFrame()
                st.error(f"No se pudo consultar el historial: {e}")

            if not df_legacy.empty:
                # Solo nombres que NO son el S/N de un motor del catálogo
                df_legacy = df_legacy[~df_legacy["nombre"].str.upper().isin(sns_cat5)]

            if df_legacy.empty:
                st.success("No hay historial antiguo por nombre de posición: todo está ligado a un S/N. ✅")
            else:
                resumen = df_legacy.groupby("nombre").agg(registros=("n", "sum"), desde=("f_min", "min"), hasta=("f_max", "max")).reset_index()
                st.markdown("##### Nombres con historial sin S/N")
                st.dataframe(
                    resumen.rename(columns={"nombre": "Nombre en el historial", "registros": "Registros", "desde": "Desde", "hasta": "Hasta"}),
                    use_container_width=True
                )

                nombre_leg = st.selectbox("1. Nombre antiguo a reasignar:", resumen["nombre"].tolist(), key="sel_legacy_nombre")
                det = df_legacy[df_legacy["nombre"] == nombre_leg]
                f_min_g = pd.to_datetime(det["f_min"]).min().date()
                f_max_g = pd.to_datetime(det["f_max"]).max().date()
                st.caption(" · ".join(f"{r['tabla']}: {int(r['n'])}" for _, r in det.iterrows()))

                df_motores5 = df_cat5[df_cat5["no_serie"] != ""].copy() if not df_cat5.empty else df_cat5
                if df_motores5.empty:
                    st.warning("No hay motores con S/N en el catálogo. Asigna S/N primero.")
                else:
                    df_motores5["label"] = (
                        df_motores5["no_serie"] + " — " + df_motores5["codigo_equipo"].astype(str).str.strip()
                        + " (" + df_motores5["estatus"].fillna("").astype(str) + ")"
                    )
                    etiquetas = df_motores5["label"].tolist()
                    # Por defecto: el motor que hoy tiene ese nombre de posición
                    idx_def = 0
                    coincide = df_motores5[df_motores5["codigo_equipo"].astype(str).str.strip().str.upper() == nombre_leg.upper()]
                    if not coincide.empty:
                        idx_def = etiquetas.index(coincide.iloc[0]["label"])

                    label_dest = st.selectbox("2. Motor (S/N) al que pertenece ese historial:", etiquetas, index=idx_def, key=f"sel_legacy_dest_{nombre_leg}")
                    sn_dest = df_motores5[df_motores5["label"] == label_dest].iloc[0]["no_serie"]

                    c_f1, c_f2 = st.columns(2)
                    f_desde = c_f1.date_input("3. Desde (fecha)", value=f_min_g, key=f"leg_desde_{nombre_leg}")
                    f_hasta = c_f2.date_input("Hasta (fecha)", value=f_max_g, key=f"leg_hasta_{nombre_leg}")

                    if f_desde > f_hasta:
                        st.error("La fecha «Desde» no puede ser posterior a «Hasta».")
                    else:
                        conteos = {}
                        try:
                            with engine.connect() as conn:
                                for etq, tabla, col, fcol in TABLAS_HIST:
                                    conteos[etq] = conn.execute(
                                        text(f"SELECT COUNT(*) FROM {tabla} WHERE TRIM({col}) = :n AND {fcol} BETWEEN :d1 AND :d2;"),
                                        {"n": nombre_leg, "d1": f_desde, "d2": f_hasta}
                                    ).scalar() or 0
                        except Exception as e:
                            st.error(f"No se pudo calcular la vista previa: {e}")

                        total_prev = sum(conteos.values())
                        st.info(
                            f"Se ligarán **{total_prev}** registro(s) de «{nombre_leg}» ({f_desde.strftime('%d/%m/%Y')} – {f_hasta.strftime('%d/%m/%Y')}) "
                            f"al S/N **{sn_dest}**: " + ", ".join(f"{k}: {v}" for k, v in conteos.items())
                        )
                        confirmar_leg = st.checkbox("Confirmo que ese historial pertenece a ese motor", key=f"leg_conf_{nombre_leg}")
                        if st.button("🔗 Ligar historial", key=f"leg_btn_{nombre_leg}", disabled=(total_prev == 0 or not confirmar_leg)):
                            try:
                                with engine.begin() as conn:
                                    for etq, tabla, col, fcol in TABLAS_HIST:
                                        conn.execute(
                                            text(f"UPDATE {tabla} SET {col} = :sn WHERE TRIM({col}) = :n AND {fcol} BETWEEN :d1 AND :d2;"),
                                            {"sn": sn_dest, "n": nombre_leg, "d1": f_desde, "d2": f_hasta}
                                        )
                                limpiar_cache()
                                flash(f"✅ {total_prev} registro(s) de «{nombre_leg}» ligados al S/N {sn_dest}.")
                                st.rerun()
                            except Exception as e:
                                st.error(f"❌ Error al ligar el historial: {e}")


    with tab6:
        st.subheader("✏️ Corregir el número de serie de un motor")
        st.caption(
            "Para cuando un S/N se capturó mal. Cambia el S/N en el catálogo y en TODO su historial "
            "(inspecciones, eventos, termografías, aislamiento y movimientos) para que el motor no pierda nada."
        )
        if not es_admin():
            st.info("Solo un administrador puede corregir un número de serie.")
        else:
            df_c6 = obtener_equipos()
            df_c6 = df_c6[df_c6["no_serie"].astype(str).str.strip() != ""] if not df_c6.empty else df_c6
            if df_c6.empty:
                st.info("No hay motores con S/N en el catálogo.")
            else:
                txt6 = st.text_input("🔎 Buscar motor a corregir", placeholder="S/N, posición o marca…", key="busq_corr_sn")
                enc6 = buscar_equipos(df_c6, txt6)
                if enc6.empty:
                    st.warning("No se encontró ningún motor con ese texto.")
                else:
                    opc6 = {
                        f"{_s(r['no_serie']).strip()}  |  {_s(r['codigo_equipo']).strip()}  |  {_s(r.get('marca_modelo')) or 'N/A'}": (_s(r["no_serie"]).strip(), _s(r["codigo_equipo"]).strip())
                        for _, r in enc6.iterrows()
                    }
                    sel6 = st.selectbox("Motor", list(opc6.keys()), key="corr_sn_motor")
                    sn_old, cod6 = opc6[sel6]
                    sn_new = st.text_input("S/N correcto", key=f"corr_sn_nuevo_{sn_old}").strip()

                    TABLAS_SN = [
                        ("Inspecciones eléctricas", "inspecciones_bombas", "equipo"),
                        ("Eventos", "registro_eventos", "equipo"),
                        ("Termografías", "inspecciones_termograficas", "equipo_id"),
                        ("Pruebas de aislamiento", "pruebas_aislamiento", "equipo"),
                        ("Movimientos", "movimientos_equipo", "no_serie"),
                    ]
                    try:
                        with engine.connect() as conn:
                            cuentas6 = {
                                etq: int(conn.execute(text(f"SELECT COUNT(*) FROM {tb} WHERE TRIM({col}) = :s"), {"s": sn_old}).scalar() or 0)
                                for etq, tb, col in TABLAS_SN
                            }
                    except Exception as e:
                        cuentas6 = {}
                        st.error(f"No se pudo consultar el historial del motor: {e}")

                    if cuentas6:
                        st.markdown(f"Registros ligados a **{sn_old}** que se moverán al nuevo S/N:")
                        st.dataframe(pd.DataFrame({"Tabla": list(cuentas6.keys()), "Registros": list(cuentas6.values())}),
                                     use_container_width=True, hide_index=True)

                    existentes6 = {_s(x).strip().upper() for x in df_c6["no_serie"].tolist()}
                    error6 = None
                    if not sn_new:
                        error6 = "Escribe el S/N correcto."
                    elif sn_new.upper() == sn_old.upper() and sn_new == sn_old:
                        error6 = "El S/N nuevo es igual al actual."
                    elif sn_new.upper() != sn_old.upper() and sn_new.upper() in existentes6:
                        error6 = f"Ya existe otro motor con el S/N {sn_new}. Si es el mismo motor registrado dos veces, hay que resolverlo aparte."
                    if error6 and sn_new:
                        st.error(error6)

                    confirmar6 = st.checkbox(f"Confirmo cambiar el S/N de {sn_old} a {sn_new or '…'} en el catálogo y en todo su historial", key=f"corr_sn_conf_{sn_old}")
                    if st.button("💾 Corregir S/N", disabled=bool(error6) or not confirmar6, key="btn_corr_sn"):
                        try:
                            with engine.begin() as conn:
                                conn.execute(text("UPDATE catalogo_equipos SET no_serie = :n WHERE codigo_equipo = :c AND TRIM(no_serie) = :o"),
                                             {"n": sn_new, "c": cod6, "o": sn_old})
                                for etq, tb, col in TABLAS_SN:
                                    conn.execute(text(f"UPDATE {tb} SET {col} = :n WHERE TRIM({col}) = :o"), {"n": sn_new, "o": sn_old})
                                registrar_movimiento(conn, sn_new, "Corrección de S/N", cod6, cod6, "", "",
                                                     motivo=f"Corrección de S/N: {sn_old} → {sn_new}")
                            limpiar_cache()
                            flash(f"✅ S/N corregido: {sn_old} → {sn_new}. Se actualizó el catálogo y {sum(cuentas6.values())} registro(s) de historial.")
                            st.rerun()
                        except Exception as e:
                            st.error(f"❌ No se pudo corregir el S/N (no se cambió nada): {e}")


# =========================================================
# 3. NUEVA INSPECCIÓN ELÉCTRICA
# =========================================================
elif opcion == "Nueva Inspección Eléctrica":
    st.title("📋 Lectura Electromecánica en Campo")

    df_equipos_cat = obtener_equipos()
    df_activos = equipos_seleccionables(df_equipos_cat)

    with st.form(form_key("form_bomba"), clear_on_submit=False):
        st.subheader("📌 Datos Generales del Registro")
        col_f1, col_f2 = st.columns(2)
        with col_f1:
            fecha_insp = st.date_input("Fecha de Inspección", value=hoy())

            if not df_activos.empty:
                no_serie_sel, codigo_pos = selector_equipo_por_serie(df_activos, key_widget="sel_eq_insp")
            else:
                no_serie_sel = st.text_input("Número de Serie *").strip()

        with col_f2:
            tipo_equipo = st.selectbox("Tipo de Motor", ["Sumergible", "Vertical (Eje Largo)", "Centrífuga Horizontal"])
            tecnico = st.text_input("Técnico Inspector", value=st.session_state.get("usuario_actual", "Técnico"))

        st.markdown("---")
        st.caption("Todas las lecturas son obligatorias (captura 0 si el valor realmente es 0).")
        st.markdown("#### ⚡ Voltajes Fase - Fase ($V_{FF}$)")
        vf_1, vf_2, vf_3 = st.columns(3)
        v_ab = vf_1.number_input("V_ab (V)", value=None, min_value=0.0)
        v_bc = vf_2.number_input("V_bc (V)", value=None, min_value=0.0)
        v_ca = vf_3.number_input("V_ca (V)", value=None, min_value=0.0)

        st.markdown("#### 📐 Voltajes Fase - Neutro ($V_{FN}$)")
        vn_1, vn_2, vn_3 = st.columns(3)
        v_an = vn_1.number_input("V_an (V)", value=None, min_value=0.0)
        v_bn = vn_2.number_input("V_bn (V)", value=None, min_value=0.0)
        v_cn = vn_3.number_input("V_cn (V)", value=None, min_value=0.0)

        st.markdown("#### 🔌 Consumos de Corriente por Fase")
        i_col1, i_col2, i_col3 = st.columns(3)
        i_a = i_col1.number_input("Fase A (A)", value=None, min_value=0.0)
        i_b = i_col2.number_input("Fase B (A)", value=None, min_value=0.0)
        i_c = i_col3.number_input("Fase C (A)", value=None, min_value=0.0)

        observaciones = st.text_area("Observaciones adicionales")
        confirmar = st.checkbox("Confirmo las lecturas marcadas como inusuales / guardar de todos modos")

        c_btn1, c_btn2 = st.columns(2)
        enviado = c_btn1.form_submit_button("💾 Guardar Registro", use_container_width=True)
        btn_can = c_btn2.form_submit_button("❌ Cancelar", type="secondary", use_container_width=True)

        if btn_can:
            reset_form("form_bomba")
            st.rerun()

        if enviado:
            lecturas = [v_ab, v_bc, v_ca, v_an, v_bn, v_cn, i_a, i_b, i_c]
            if not no_serie_sel:
                st.error("Selecciona o captura el número de serie del equipo.")
            elif any(x is None for x in lecturas):
                st.error("Faltan lecturas por capturar. No se permiten campos vacíos.")
            else:
                fla, fs, vnom = params_equipo(df_equipos_cat, no_serie_sel)

                # Validaciones de coherencia (detectan dedazos tipo 4400 V en vez de 440 V)
                avisos = []
                if vnom:
                    for nombre, val in (("V_ab", v_ab), ("V_bc", v_bc), ("V_ca", v_ca)):
                        if abs(val - vnom) / vnom > 0.25:
                            avisos.append(f"{nombre} = {val:g} V difiere más de 25% del nominal ({vnom:g} V).")
                if fla:
                    for nombre, val in (("Fase A", i_a), ("Fase B", i_b), ("Fase C", i_c)):
                        if val > 2 * fla:
                            avisos.append(f"{nombre} = {val:g} A supera 2 veces el FLA ({fla:g} A).")
                try:
                    with engine.connect() as conn:
                        dup = conn.execute(
                            text("SELECT COUNT(*) FROM inspecciones_bombas WHERE TRIM(equipo) = TRIM(:e) AND fecha = :f;"),
                            {"e": str(no_serie_sel).strip(), "f": fecha_insp}
                        ).scalar()
                    if dup:
                        avisos.append(f"Ya existe una lectura de este motor con fecha {fecha_insp.strftime('%d/%m/%Y')}.")
                except Exception as e:
                    logger.warning(f"No se pudo verificar duplicados: {e}")

                if avisos and not confirmar:
                    st.error("Revisa los datos antes de guardar:\n\n" + "\n".join(f"- {a}" for a in avisos) +
                             "\n\nSi son correctos, marca la casilla de confirmación y guarda de nuevo.")
                else:
                    desb_v_ff = calcular_desbalance(v_ab, v_bc, v_ca)
                    desb_v_fn = calcular_desbalance(v_an, v_bn, v_cn)
                    desb_i = calcular_desbalance(i_a, i_b, i_c)
                    i_prom = (i_a + i_b + i_c) / 3.0
                    factor_carga_calc = round((i_prom / fla) * 100, 2) if fla else None

                    estado_eval, motivos = evaluar_estado_electrico(desb_v_ff, desb_v_fn, desb_i, factor_carga_calc, fs)

                    insert_query = text("""
                    INSERT INTO inspecciones_bombas
                    (fecha, equipo, tipo, v_ab, v_bc, v_ca, desbalance_v_ff, v_an, v_bn, v_cn, desbalance_v_fn, i_a, i_b, i_c, desbalance_i, factor_carga, estado, tecnico, observaciones)
                    VALUES
                    (:fecha, :equipo, :tipo, :v_ab, :v_bc, :v_ca, :desbalance_v_ff, :v_an, :v_bn, :v_cn, :desbalance_v_fn, :i_a, :i_b, :i_c, :desbalance_i, :factor_carga, :estado, :tecnico, :observaciones);
                    """)
                    try:
                        with engine.begin() as conn:
                            conn.execute(insert_query, {
                                "fecha": fecha_insp, "equipo": str(no_serie_sel).strip(), "tipo": str(tipo_equipo),
                                "v_ab": v_ab, "v_bc": v_bc, "v_ca": v_ca, "desbalance_v_ff": desb_v_ff,
                                "v_an": v_an, "v_bn": v_bn, "v_cn": v_cn, "desbalance_v_fn": desb_v_fn,
                                "i_a": i_a, "i_b": i_b, "i_c": i_c, "desbalance_i": desb_i,
                                "factor_carga": factor_carga_calc,
                                "estado": estado_eval, "tecnico": tecnico, "observaciones": observaciones
                            })
                        limpiar_cache()
                        reset_form("form_bomba")
                        detalle = f" — {', '.join(motivos)}" if motivos else ""
                        aviso_fla = "" if fla else " (el motor no tiene FLA en el catálogo: sin factor de carga)"
                        flash(f"✅ Lectura guardada para el motor S/N **{no_serie_sel}** (Estado: {estado_eval}){detalle}{aviso_fla}.",
                              "success" if estado_eval == "Normal" else "warning")
                        st.rerun()
                    except Exception as e:
                        st.error(f"❌ Error al insertar datos: {e}")


# =========================================================
# 4. INSPECCIÓN TERMOGRÁFICA (FLIR)
# =========================================================
elif opcion == "🔥 Inspección Termográfica (FLIR)":
    st.title("🔥 Registro Termográfico Completo (Vaciado FLIR)")
    df_equipos_cat = obtener_equipos()
    df_sel_termo = equipos_seleccionables(df_equipos_cat)

    tab_termo_nuevo, tab_termo_historial = st.tabs(["➕ Vaciar Inspección Completa", "📜 Historial Térmico"])

    with tab_termo_nuevo:
        with st.form(form_key("form_termografia_completa"), clear_on_submit=False):
            col_eq, col_fecha = st.columns(2)
            with col_eq:
                if not df_sel_termo.empty:
                    no_serie_termo, _ = selector_equipo_por_serie(df_sel_termo, key_widget="sel_termo_eq")
                else:
                    no_serie_termo = st.text_input("Número de Serie *").strip()
            with col_fecha:
                fecha_termo = st.date_input("Fecha de Inspección", value=hoy())

            c_amb1, c_amb2 = st.columns(2)
            t_amb = c_amb1.number_input("🌡️ Temperatura ambiente (°C) *", value=None, step=0.1)
            emisividad = c_amb2.number_input("Emisividad configurada en la cámara", value=0.95, min_value=0.01, max_value=1.0, step=0.01)

            st.markdown("---")
            st.caption("Todas las temperaturas son obligatorias.")
            st.subheader("⚙️ 1. Motor (Mecánico / Térmico)")
            m1, m2, m3 = st.columns(3)
            t_bal_sup = m1.number_input("🔩 Balero Superior (°C)", value=None, step=0.1)
            t_bal_inf = m2.number_input("🔩 Balero Inferior (°C)", value=None, step=0.1)
            t_carcasa = m3.number_input("📦 Carcasa (°C)", value=None, step=0.1)

            st.subheader("⚡ 2. ITM")
            i1, i2, i3 = st.columns(3)
            t_itm_a = i1.number_input("Fase A (°C)", value=None, step=0.1)
            t_itm_b = i2.number_input("Fase B (°C)", value=None, step=0.1)
            t_itm_c = i3.number_input("Fase C (°C)", value=None, step=0.1)

            observaciones_gen = st.text_area("Observaciones Generales")
            btn_guardar_termo = st.form_submit_button("💾 Guardar Inspección Completa")

            if btn_guardar_termo:
                temps = [t_amb, t_bal_sup, t_bal_inf, t_carcasa, t_itm_a, t_itm_b, t_itm_c]
                if not no_serie_termo:
                    st.error("Selecciona o captura el número de serie del equipo.")
                elif any(t is None for t in temps):
                    st.error("Faltan temperaturas por capturar.")
                else:
                    componentes = [
                        {"punto": "Motor (Mecánico/Térmico)", "t": (t_bal_sup, t_bal_inf, t_carcasa),
                         "etiquetas": "Balero sup. / Balero inf. / Carcasa", "es_motor": True},
                        {"punto": "ITM (Interruptor Termomagnético)", "t": (t_itm_a, t_itm_b, t_itm_c),
                         "etiquetas": "Fase A / Fase B / Fase C", "es_motor": False},
                    ]
                    q_ins = text("""
                    INSERT INTO inspecciones_termograficas
                    (equipo_id, fecha_inspeccion, punto_medicion, hot_spot, spot_1, spot_2, spot_3, desbalance_max, delta_hotspot,
                     estado, observaciones, tecnico, etiquetas, temp_ambiente, emisividad, delta_ambiente)
                    VALUES (:eq, :f, :p, :hot, :s1, :s2, :s3, :desbal, :delta, :est, :obs, :tec, :etq, :amb, :emi, :dam);
                    """)
                    tec_actual = st.session_state.get("usuario_actual", "Sistema")
                    try:
                        estados = []
                        with engine.begin() as conn:
                            for item in componentes:
                                t1, t2, t3 = item["t"]
                                hot, desbal, delta, est = evaluar_termografia(t1, t2, t3, item["es_motor"])
                                estados.append(f"{item['punto'].split(' ')[0]}: {est}")
                                conn.execute(q_ins, {
                                    "eq": str(no_serie_termo).strip(), "f": fecha_termo, "p": item["punto"],
                                    "hot": hot, "s1": t1, "s2": t2, "s3": t3, "desbal": desbal,
                                    "delta": delta, "est": est, "obs": observaciones_gen, "tec": tec_actual,
                                    "etq": item["etiquetas"], "amb": t_amb, "emi": emisividad,
                                    "dam": round(hot - t_amb, 2)
                                })
                        limpiar_cache()
                        reset_form("form_termografia_completa")
                        flash(f"✅ Inspección registrada para S/N **{no_serie_termo}** ({' | '.join(estados)}).")
                        st.rerun()
                    except Exception as e:
                        st.error(f"❌ Error al guardar termografía: {e}")

    with tab_termo_historial:
        df_termo = obtener_termografias()
        if df_termo.empty:
            st.info("Aún no hay inspecciones termográficas registradas.")
        else:
            df_termo_filt = aplicar_filtros_tabla(df_termo, col_fecha="fecha_inspeccion", key_suffix="hist_termo")
            st.dataframe(df_termo_filt, use_container_width=True)
            st.caption("delta_hotspot = punto más caliente − promedio de los 3 puntos · delta_ambiente = punto más caliente − temperatura ambiente (registros nuevos).")


# =========================================================
# 5. REGISTRO DE EVENTOS (BITÁCORA)
# =========================================================
elif opcion == "Registro de Eventos":
    st.title("🚨 Bitácora y Registro de Eventos")

    df_equipos_cat = obtener_equipos()

    tab_nuevo, tab_historial, tab_gestion = st.tabs([
        "➕ Registrar Evento",
        "📋 Bitácora de Eventos",
        "🛠️ Editar / Eliminar Evento"
    ])

    with tab_nuevo:
        st.caption("El semáforo del dashboard se calcula con los eventos abiertos: no necesitas cambiar el estatus del equipo a mano. "
                   f"Para un bloqueo por mantenimiento programado usa el tipo «{TIPO_BLOQUEO}»: se muestra como 🔒 Bloqueado y no cuenta como alerta.")
        with st.form(form_key("form_evento"), clear_on_submit=False):
            col1, col2 = st.columns(2)

            with col1:
                col_f_ev, col_h_ev = st.columns(2)
                with col_f_ev:
                    fecha_ev = st.date_input("Fecha del Evento *", value=hoy())
                with col_h_ev:
                    hora_ev = st.time_input("Hora del Evento *", value=ahora().time())

                if not df_equipos_cat.empty:
                    no_serie_ev, _ = selector_equipo_por_serie(df_equipos_cat, key_widget="sel_eq_evento_n")
                else:
                    no_serie_ev = st.text_input("Número de Serie Afectado *")

                tipo_ev = st.selectbox("Tipo de Evento *", TIPOS_EVENTO)

            with col2:
                severidad_ev = st.select_slider("Nivel de Severidad", options=SEVERIDADES)
                descripcion_ev = st.text_area("Descripción / Causa Raíz", placeholder="Detalla qué sucedió exactamente...")
                accion_ev = st.text_input("Acción Inmediata Tomada", placeholder="Ej. Se aisló el equipo y notificó...")
                estatus_ev = st.selectbox("Estatus del Evento", ["Abierto", "En Revisión", "Resuelto"])

            sacar_servicio = st.checkbox("Además, marcar el equipo como «Fuera de Servicio» en el catálogo")

            st.divider()
            col_b_ev1, col_b_ev2 = st.columns(2)
            btn_evento = col_b_ev1.form_submit_button("💾 Guardar Evento en BD", use_container_width=True)
            btn_cancelar_ev = col_b_ev2.form_submit_button("❌ Cancelar", type="secondary", use_container_width=True)

            if btn_cancelar_ev:
                reset_form("form_evento")
                st.rerun()

            if btn_evento:
                if not no_serie_ev:
                    st.error("Selecciona o captura el número de serie del equipo.")
                else:
                    q_ins_ev = text("""
                        INSERT INTO registro_eventos (fecha_hora, equipo, tipo_evento, severidad, descripcion, accion_tomada, estatus, reportado_por)
                        VALUES (:fh, :eq, :te, :sev, :desc, :acc, :est, :rep);
                    """)
                    params_ev = {
                        "fh": datetime.combine(fecha_ev, hora_ev),
                        "eq": str(no_serie_ev).strip(),
                        "te": tipo_ev, "sev": severidad_ev,
                        "desc": descripcion_ev, "acc": accion_ev, "est": estatus_ev,
                        "rep": st.session_state.get("usuario_actual", "Sistema")
                    }
                    try:
                        with engine.begin() as conn:
                            conn.execute(q_ins_ev, params_ev)
                            if sacar_servicio:
                                conn.execute(
                                    text("UPDATE catalogo_equipos SET estatus = 'Fuera de Servicio' WHERE TRIM(no_serie) = TRIM(:eq);"),
                                    {"eq": str(no_serie_ev).strip()}
                                )
                        limpiar_cache()
                        reset_form("form_evento")
                        extra = " El equipo quedó «Fuera de Servicio»." if sacar_servicio else ""
                        flash(f"✅ Evento registrado para el S/N **{no_serie_ev}**.{extra}")
                        st.rerun()
                    except Exception as e:
                        st.error(f"❌ Error al guardar el evento: {e}")

    with tab_historial:
        df_eventos = obtener_eventos()
        df_cat = obtener_equipos()

        if df_eventos.empty:
            st.info("Aún no hay eventos ni incidentes registrados.")
        else:
            df_eventos = df_eventos.copy()
            map_serie_a_pos = dict(zip(df_cat["no_serie"].astype(str).str.strip(), df_cat["codigo_equipo"].astype(str).str.strip())) if not df_cat.empty else {}
            # La posición se muestra como estaba el motor AL MOMENTO del evento (según la bitácora de movimientos)
            df_mov_ev = obtener_movimientos()
            df_eventos["posicion_mostrada"] = df_eventos.apply(
                lambda r: posicion_en_fecha(
                    df_mov_ev, r["equipo"], r["fecha_hora"],
                    map_serie_a_pos.get(str(r["equipo"]).strip(), str(r["equipo"]))
                ), axis=1
            )

            df_evt_filtered = aplicar_filtros_tabla(df_eventos, col_fecha="fecha_hora", key_suffix="registro_eventos")

            filtro_sev = st.multiselect("Filtrar por Severidad:", df_eventos["severidad"].dropna().unique())
            if filtro_sev:
                df_evt_filtered = df_evt_filtered[df_evt_filtered["severidad"].isin(filtro_sev)]

            st.markdown(f"### 📋 Historial de Bitácora ({len(df_evt_filtered)} eventos encontrados)")
            st.divider()

            for _, row in df_evt_filtered.iterrows():
                estatus = row.get("estatus", "Abierto")
                icono_est = "🟢" if estatus == "Resuelto" else ("🟡" if estatus == "En Revisión" else "🔴")

                titulo_tarjeta = f"{icono_est} ID #{row['id']} | **Pos: {row['posicion_mostrada']}** (S/N: {row['equipo']}) — {row['tipo_evento']} [{estatus}]"

                with st.expander(titulo_tarjeta):
                    c1, c2, c3 = st.columns(3)
                    with c1:
                        st.markdown(f"**📅 Fecha y Hora:**\n{row['fecha_hora']}")
                    with c2:
                        st.markdown(f"**⚡ Severidad:**\n{row['severidad']}")
                    with c3:
                        st.markdown(f"**👤 Reportado por:**\n{_s(row.get('reportado_por')) or 'N/A'}")

                    dur_ev = duracion_evento(row["fecha_hora"], row.get("fecha_cierre"))
                    if dur_ev is not None:
                        st.markdown(f"**⏱️ Cierre:** {pd.to_datetime(row['fecha_cierre']).strftime('%d/%m/%Y %H:%M')} · **Duración:** {formatear_duracion(dur_ev)}")
                    elif estatus != "Resuelto":
                        dias_ab = (ahora() - pd.to_datetime(row["fecha_hora"]).to_pydatetime()).days
                        st.markdown(f"**⏳ Abierto desde hace:** {max(dias_ab, 0)} día(s)")

                    st.markdown("---")
                    st.markdown("**📝 Descripción / Causa Raíz:**")
                    st.info(_s(row["descripcion"]) or "Sin descripción.")

                    st.markdown("**🛠️ Acciones Tomadas e Historial de Cierre:**")
                    st.success(_s(row["accion_tomada"]) or "Sin acciones registradas aún.")

            # --- Tiempo fuera de servicio / bloqueado por motor (solo eventos cerrados con hora de cierre) ---
            with st.expander("⏱️ Tiempo fuera por motor (eventos cerrados, según el filtro actual)"):
                df_dur = df_evt_filtered.copy()
                df_dur["_dur"] = df_dur.apply(lambda r: duracion_evento(r["fecha_hora"], r.get("fecha_cierre")), axis=1)
                df_dur = df_dur[df_dur["_dur"].notna()]
                if df_dur.empty:
                    st.caption("Aún no hay eventos cerrados con hora de cierre en este filtro. "
                               "Los cierres anteriores a esta versión solo guardaban la fecha.")
                else:
                    df_dur["horas"] = pd.to_timedelta(df_dur["_dur"]).dt.total_seconds() / 3600.0
                    df_dur["tipo_grupo"] = np.where(df_dur["tipo_evento"] == TIPO_BLOQUEO, "Bloqueo programado", "Falla / otros")
                    resumen_dur = (
                        df_dur.groupby(["equipo", "tipo_grupo"])
                        .agg(eventos=("id", "count"), horas=("horas", "sum"))
                        .reset_index()
                    )
                    resumen_dur["Posición actual"] = resumen_dur["equipo"].astype(str).str.strip().map(map_serie_a_pos).fillna("")
                    resumen_dur["horas"] = resumen_dur["horas"].round(1)
                    st.dataframe(
                        resumen_dur.rename(columns={"equipo": "S/N", "tipo_grupo": "Tipo", "eventos": "Eventos", "horas": "Horas"})
                        [["S/N", "Posición actual", "Tipo", "Eventos", "Horas"]],
                        use_container_width=True
                    )

            st.divider()
            csv_ev = df_evt_filtered.to_csv(index=False).encode("utf-8")
            st.download_button("📥 Exportar Eventos a CSV", data=csv_ev, file_name=f"eventos_{ahora().strftime('%Y%m%d')}.csv", mime="text/csv")

    with tab_gestion:
        df_eventos = obtener_eventos()
        df_cat_ges = obtener_equipos()

        if df_eventos.empty:
            st.info("No hay eventos registrados para modificar o eliminar.")
        else:
            st.subheader("🛠️ Administrar o Reconectar / Cerrar Eventos")

            map_s_p = dict(zip(df_cat_ges["no_serie"].astype(str).str.strip(), df_cat_ges["codigo_equipo"].astype(str).str.strip())) if not df_cat_ges.empty else {}

            opciones_eventos = {}
            for _, row in df_eventos.iterrows():
                serial_val = str(row["equipo"]).strip()
                pos_val = map_s_p.get(serial_val, serial_val)
                label_opt = f"ID #{row['id']} | Pos: {pos_val} (S/N: {serial_val}) | {row['tipo_evento']} [{row['estatus']}]"
                opciones_eventos[label_opt] = int(row["id"])

            label_evt_sel = st.selectbox("Selecciona el evento a gestionar:", list(opciones_eventos.keys()))
            id_evt_sel = opciones_eventos[label_evt_sel]
            evt_registro = df_eventos[df_eventos["id"] == id_evt_sel].iloc[0]

            col_cerrar_evt, col_edit_evt, col_del_evt = st.columns(3)

            with col_cerrar_evt:
                with st.expander("⚡ Reconectar Motor / Cerrar Evento", expanded=True):
                    if evt_registro["estatus"] == "Resuelto":
                        st.success(f"✅ El evento ID #{id_evt_sel} ya se encuentra resuelto/cerrado.")
                    else:
                        with st.form(f"form_cerrar_evt_{id_evt_sel}", clear_on_submit=False):
                            st.caption(f"**Motor S/N:** {evt_registro['equipo']}")
                            st.caption(f"**Causa inicial:** {evt_registro['tipo_evento']}")

                            nuevo_estatus = st.selectbox("Nuevo Estatus", ["Resuelto", "En Revisión"])
                            col_fc1, col_fc2 = st.columns(2)
                            fecha_cierre = col_fc1.date_input("Fecha de Reconexión/Cierre", value=hoy())
                            hora_cierre = col_fc2.time_input("Hora de Reconexión/Cierre", value=ahora().time())
                            accion_reconexion = st.text_area("Detalle de la Reconexión / Solución", placeholder="Ej. Se corrigió la falla de aislamiento...")
                            regresar_operativo = st.checkbox(
                                "Al resolver, regresar el equipo a «Operativo» (solo si estaba Fuera de Servicio / En Mantenimiento y no tiene otros eventos abiertos)",
                                value=True
                            )

                            col_bc1, col_bc2 = st.columns(2)
                            btn_reconectar = col_bc1.form_submit_button("💾 Guardar y Cerrar", use_container_width=True)
                            btn_cancelar_close = col_bc2.form_submit_button("❌ Cancelar", type="secondary", use_container_width=True)

                            if btn_cancelar_close:
                                st.rerun()

                            if btn_reconectar:
                                fh_cierre = datetime.combine(fecha_cierre, hora_cierre)
                                if not accion_reconexion.strip():
                                    st.warning("⚠️ Debes ingresar el detalle de la acción realizada.")
                                elif nuevo_estatus == "Resuelto" and fh_cierre < pd.to_datetime(evt_registro["fecha_hora"]).to_pydatetime():
                                    st.error("La fecha y hora de cierre no pueden ser anteriores al inicio del evento "
                                             f"({pd.to_datetime(evt_registro['fecha_hora']).strftime('%d/%m/%Y %H:%M')}).")
                                else:
                                    usuario_actual = st.session_state.get("usuario_actual", "Sistema")
                                    accion_previa = _s(evt_registro["accion_tomada"]).strip()
                                    registro_cierre = f"[{fh_cierre.strftime('%d/%m/%Y %H:%M')} - {usuario_actual}]: {accion_reconexion.strip()}"
                                    accion_final = f"{accion_previa}\n\n{registro_cierre}".strip()

                                    q_close_evt = text("UPDATE registro_eventos SET estatus = :est, accion_tomada = :acc, fecha_cierre = :fc WHERE id = :id;")
                                    q_regresar = text("""
                                        UPDATE catalogo_equipos SET estatus = 'Operativo'
                                        WHERE TRIM(no_serie) = TRIM(:eq)
                                          AND estatus IN ('Fuera de Servicio', 'En Mantenimiento')
                                          AND NOT EXISTS (
                                              SELECT 1 FROM registro_eventos e
                                              WHERE e.id <> :id AND TRIM(e.equipo) = TRIM(:eq)
                                                AND e.estatus IN ('Abierto', 'En Revisión')
                                          );
                                    """)
                                    try:
                                        with engine.begin() as conn:
                                            conn.execute(q_close_evt, {
                                                "est": nuevo_estatus, "acc": accion_final, "id": int(id_evt_sel),
                                                "fc": fh_cierre if nuevo_estatus == "Resuelto" else None
                                            })
                                            if nuevo_estatus == "Resuelto" and regresar_operativo:
                                                conn.execute(q_regresar, {"eq": str(evt_registro["equipo"]).strip(), "id": int(id_evt_sel)})
                                        limpiar_cache()
                                        flash(f"✅ Evento #{id_evt_sel} actualizado a «{nuevo_estatus}».")
                                        st.rerun()
                                    except Exception as e:
                                        st.error(f"❌ Error al actualizar evento: {e}")

            with col_edit_evt:
                with st.expander("✏️ Modificar Evento Seleccionado"):
                    with st.form(f"form_edit_evt_{id_evt_sel}"):
                        fh_val = pd.to_datetime(evt_registro["fecha_hora"]).to_pydatetime()

                        edit_f_ev = st.date_input("Fecha", value=fh_val.date())
                        edit_h_ev = st.time_input("Hora", value=fh_val.time())

                        if not df_cat_ges.empty:
                            lista_sn_opt = [s for s in df_cat_ges["no_serie"].astype(str).str.strip().tolist() if s]
                            current_sn = str(evt_registro["equipo"]).strip()
                            idx_sn = lista_sn_opt.index(current_sn) if current_sn in lista_sn_opt else 0
                            edit_eq_ev = st.selectbox("S/N Motor Correcto", lista_sn_opt, index=idx_sn)
                        else:
                            edit_eq_ev = st.text_input("S/N Motor", value=str(evt_registro["equipo"])).strip()

                        idx_tipo_evt = TIPOS_EVENTO.index(evt_registro["tipo_evento"]) if evt_registro["tipo_evento"] in TIPOS_EVENTO else 0
                        edit_tipo_ev = st.selectbox("Tipo de Evento", TIPOS_EVENTO, index=idx_tipo_evt)

                        idx_sev = SEVERIDADES.index(evt_registro["severidad"]) if evt_registro["severidad"] in SEVERIDADES else 0
                        edit_sev_ev = st.selectbox("Severidad", SEVERIDADES, index=idx_sev)

                        edit_desc_ev = st.text_area("Descripción", value=_s(evt_registro["descripcion"]))
                        edit_acc_ev = st.text_area("Acción Tomada", value=_s(evt_registro["accion_tomada"]))

                        estatus_lista = ["Abierto", "En Revisión", "Resuelto"]
                        idx_est = estatus_lista.index(evt_registro["estatus"]) if evt_registro["estatus"] in estatus_lista else 0
                        edit_est_ev = st.selectbox("Estatus", estatus_lista, index=idx_est)

                        st.divider()
                        col_be1, col_be2 = st.columns(2)
                        btn_update_evt = col_be1.form_submit_button("💾 Guardar Cambios", use_container_width=True)
                        btn_cancelar_edit_evt = col_be2.form_submit_button("❌ Cancelar", type="secondary", use_container_width=True)

                        if btn_cancelar_edit_evt:
                            st.rerun()

                        if btn_update_evt:
                            new_fh = datetime.combine(edit_f_ev, edit_h_ev)
                            q_upd_evt = text("""
                                UPDATE registro_eventos
                                SET fecha_hora = :fh, equipo = :eq, tipo_evento = :te, severidad = :sev,
                                    descripcion = :desc, accion_tomada = :acc, estatus = :est,
                                    fecha_cierre = CASE WHEN CAST(:est AS VARCHAR) = 'Resuelto' THEN fecha_cierre ELSE NULL END
                                WHERE id = :id;
                            """)
                            try:
                                with engine.begin() as conn:
                                    conn.execute(q_upd_evt, {
                                        "fh": new_fh, "eq": edit_eq_ev, "te": edit_tipo_ev, "sev": edit_sev_ev,
                                        "desc": edit_desc_ev, "acc": edit_acc_ev, "est": edit_est_ev, "id": int(id_evt_sel)
                                    })
                                limpiar_cache()
                                flash(f"✅ Evento #{id_evt_sel} actualizado.")
                                st.rerun()
                            except Exception as e:
                                st.error(f"❌ Error al actualizar: {e}")

            with col_del_evt:
                with st.expander("🗑️ Eliminar Evento Seleccionado"):
                    if not es_admin():
                        st.info("Solo un administrador puede eliminar eventos.")
                    else:
                        st.warning(f"⚠️ ¿Eliminar registro **ID #{id_evt_sel}**?")
                        if st.button("❌ Confirmar Eliminación", key=f"del_evt_{id_evt_sel}"):
                            try:
                                with engine.begin() as conn:
                                    conn.execute(text("DELETE FROM registro_eventos WHERE id = :id;"), {"id": int(id_evt_sel)})
                                limpiar_cache()
                                flash(f"✅ Evento #{id_evt_sel} eliminado.")
                                st.rerun()
                            except Exception as e:
                                st.error(f"❌ Error al eliminar: {e}")


# =========================================================
# 6. HISTORIAL DE MEDICIONES
# =========================================================
elif opcion == "Historial de Mediciones":
    st.title("📊 Historial y Gestión de Inspecciones Eléctricas")
    df = obtener_datos()
    df_cat_hist = obtener_equipos()

    if df.empty:
        st.info("No hay registros en la base de datos.")
    else:
        st.subheader("📋 Registros Existentes")
        df_filtrado = aplicar_filtros_tabla(df, col_fecha="fecha", key_suffix="historial_mediciones")
        if not df_filtrado.empty:
            # Posición que tenía el motor el día de la lectura (el historial sigue al S/N)
            df_mov_med = obtener_movimientos()
            df_filtrado = df_filtrado.copy()
            df_filtrado["posicion_en_fecha"] = df_filtrado.apply(
                lambda r: posicion_en_fecha(df_mov_med, r["equipo"], r["fecha"], r["posicion_actual"], fin_de_dia=True), axis=1
            )
        st.dataframe(formatear_df_porcentajes(df_filtrado), use_container_width=True)

        st.markdown("---")
        st.subheader("🛠️ Modificar o Eliminar un Registro")
        lista_ids = df_filtrado["id"].tolist() if not df_filtrado.empty else df["id"].tolist()
        id_seleccionado = int(st.selectbox("Selecciona ID del registro:", lista_ids))
        registro = df[df["id"] == id_seleccionado].iloc[0]

        col_accion1, col_accion2 = st.columns(2)
        with col_accion1:
            with st.expander("✏️ Editar Registro Seleccionado"):
                with st.form(f"form_editar_{id_seleccionado}"):
                    edit_fecha = st.date_input("Fecha", value=pd.to_datetime(registro["fecha"]).date())
                    sns_cat = [s for s in df_cat_hist["no_serie"].astype(str).str.strip().tolist() if s] if not df_cat_hist.empty else []
                    sn_actual = str(registro["equipo"]).strip()
                    if sn_actual not in sns_cat:
                        sns_cat = [sn_actual] + sns_cat
                    edit_equipo = st.selectbox("S/N Motor (solo para corregir una lectura asignada al motor equivocado)", sns_cat, index=sns_cat.index(sn_actual))
                    e1, e2, e3 = st.columns(3)
                    edit_v_ab = e1.number_input("V_ab", value=_f(registro["v_ab"]))
                    edit_v_bc = e2.number_input("V_bc", value=_f(registro["v_bc"]))
                    edit_v_ca = e3.number_input("V_ca", value=_f(registro["v_ca"]))
                    e4, e5, e6 = st.columns(3)
                    edit_v_an = e4.number_input("V_an", value=_f(registro["v_an"]))
                    edit_v_bn = e5.number_input("V_bn", value=_f(registro["v_bn"]))
                    edit_v_cn = e6.number_input("V_cn", value=_f(registro["v_cn"]))
                    e8, e9, e10 = st.columns(3)
                    edit_i_a = e8.number_input("I_a", value=_f(registro["i_a"]))
                    edit_i_b = e9.number_input("I_b", value=_f(registro["i_b"]))
                    edit_i_c = e10.number_input("I_c", value=_f(registro["i_c"]))
                    edit_obs = st.text_area("Observaciones", value=_s(registro["observaciones"]))

                    btn_act = st.form_submit_button("💾 Guardar Cambios")
                    if btn_act:
                        if not edit_equipo:
                            st.error("El S/N del motor es obligatorio.")
                        else:
                            # Se recalcula TODO (desbalances, factor de carga y estado) con la misma lógica que al insertar
                            fla, fs, _vn = params_equipo(df_cat_hist, edit_equipo)
                            new_desb_v_ff = calcular_desbalance(edit_v_ab, edit_v_bc, edit_v_ca)
                            new_desb_v_fn = calcular_desbalance(edit_v_an, edit_v_bn, edit_v_cn)
                            new_desb_i = calcular_desbalance(edit_i_a, edit_i_b, edit_i_c)
                            i_prom_e = (edit_i_a + edit_i_b + edit_i_c) / 3.0
                            new_fc = round((i_prom_e / fla) * 100, 2) if fla else None
                            new_estado, _motivos = evaluar_estado_electrico(new_desb_v_ff, new_desb_v_fn, new_desb_i, new_fc, fs)

                            update_query = text("""
                            UPDATE inspecciones_bombas SET
                                fecha = :fecha, equipo = :equipo,
                                v_ab = :v_ab, v_bc = :v_bc, v_ca = :v_ca, desbalance_v_ff = :desb_vff,
                                v_an = :v_an, v_bn = :v_bn, v_cn = :v_cn, desbalance_v_fn = :desb_vfn,
                                i_a = :i_a, i_b = :i_b, i_c = :i_c, desbalance_i = :desb_i,
                                factor_carga = :fc, estado = :estado, observaciones = :obs
                            WHERE id = :id;
                            """)
                            try:
                                with engine.begin() as conn:
                                    conn.execute(update_query, {
                                        "fecha": edit_fecha, "equipo": edit_equipo,
                                        "v_ab": edit_v_ab, "v_bc": edit_v_bc, "v_ca": edit_v_ca, "desb_vff": new_desb_v_ff,
                                        "v_an": edit_v_an, "v_bn": edit_v_bn, "v_cn": edit_v_cn, "desb_vfn": new_desb_v_fn,
                                        "i_a": edit_i_a, "i_b": edit_i_b, "i_c": edit_i_c, "desb_i": new_desb_i,
                                        "fc": new_fc, "estado": new_estado, "obs": edit_obs, "id": id_seleccionado
                                    })
                                limpiar_cache()
                                flash(f"✅ Registro #{id_seleccionado} actualizado (estado recalculado: {new_estado}).")
                                st.rerun()
                            except Exception as e:
                                st.error(f"❌ Error al actualizar: {e}")

        with col_accion2:
            with st.expander("🗑️ Eliminar Registro Seleccionado"):
                if not es_admin():
                    st.info("Solo un administrador puede eliminar mediciones.")
                elif st.button("❌ Confirmar Eliminación", key=f"del_med_{id_seleccionado}"):
                    try:
                        with engine.begin() as conn:
                            conn.execute(text("DELETE FROM inspecciones_bombas WHERE id = :id;"), {"id": id_seleccionado})
                        limpiar_cache()
                        flash(f"🗑️ Registro #{id_seleccionado} eliminado.")
                        st.rerun()
                    except Exception as e:
                        st.error(f"❌ Error al eliminar: {e}")


# =========================================================
# 7. PRUEBAS DE AISLAMIENTO (IEEE Std 43)
# =========================================================
elif opcion == "Pruebas de Aislamiento":
    st.title("⚡ Pruebas de Resistencia de Aislamiento (IEEE Std 43)")
    df_equipos_cat = obtener_equipos()
    df_sel_aisla = equipos_seleccionables(df_equipos_cat)

    tab_nueva_p, tab_hist_p = st.tabs(["🧪 Registrar Nueva Prueba", "📋 Historial y Tendencias"])

    with tab_nueva_p:
        with st.form(form_key("form_prueba_aislamiento"), clear_on_submit=False):
            c_a1, c_a2 = st.columns(2)
            with c_a1:
                f_prueba = st.date_input("Fecha", value=hoy())
                h_prueba = st.time_input("Hora", value=ahora().time())
                if not df_sel_aisla.empty:
                    no_serie_p, _ = selector_equipo_por_serie(df_sel_aisla, key_widget="sel_aisla_eq")
                else:
                    no_serie_p = st.text_input("Número de Serie *").strip()
                v_aplicado = st.selectbox("Tensión de Prueba CD (Megger)", [500, 1000, 2500, 5000])
                temp_c = st.number_input("Temperatura Devanado (°C) *", value=None, step=0.5)

            with c_a2:
                r_30s = st.number_input("Resistencia 30s (MΩ)", value=None, min_value=0.0)
                r_1min = st.number_input("Resistencia 1 min (MΩ) *", value=None, min_value=0.0)
                r_10min = st.number_input("Resistencia 10 min (MΩ)", value=None, min_value=0.0)
                obs_prueba = st.text_area("Observaciones")

            btn_evaluar = st.form_submit_button("📊 Evaluar y Guardar")

            if btn_evaluar:
                if not no_serie_p:
                    st.error("Selecciona o captura el número de serie del equipo.")
                elif temp_c is None:
                    st.error("⚠️ Captura la temperatura del devanado (se necesita para corregir a 40 °C).")
                elif r_1min is None or r_1min <= 0:
                    st.error("⚠️ La lectura a 1 minuto es obligatoria y debe ser mayor a 0 MΩ.")
                else:
                    r_30s_v = r_30s if r_30s and r_30s > 0 else None
                    r_10min_v = r_10min if r_10min and r_10min > 0 else None

                    r_40c = r_1min * (0.5 ** ((40.0 - temp_c) / 10.0))
                    dar_val = round(r_1min / r_30s_v, 2) if r_30s_v else None
                    pi_val = round(r_10min_v / r_1min, 2) if r_10min_v else None
                    diag_est = diagnostico_aislamiento(r_40c, r_1min, pi_val)

                    q_ins_p = text("""
                    INSERT INTO pruebas_aislamiento (fecha_hora, equipo, voltaje_prueba_v, temp_devanado_c, r_30s_mohm, r_1min_mohm, r_10min_mohm, r_40c_mohm, dar, pi, diagnostico, observaciones, realizado_por)
                    VALUES (:fh, :eq, :v, :temp, :r30, :r1m, :r10m, :r40, :dar, :pi, :diag, :obs, :rep);
                    """)
                    try:
                        with engine.begin() as conn:
                            conn.execute(q_ins_p, {
                                "fh": datetime.combine(f_prueba, h_prueba), "eq": str(no_serie_p).strip(),
                                "v": v_aplicado, "temp": temp_c, "r30": r_30s_v,
                                "r1m": r_1min, "r10m": r_10min_v, "r40": round(r_40c, 2),
                                "dar": dar_val, "pi": pi_val, "diag": diag_est, "obs": obs_prueba,
                                "rep": st.session_state.get("usuario_actual", "Sistema")
                            })
                        limpiar_cache()
                        reset_form("form_prueba_aislamiento")
                        pi_txt = f", PI = {pi_val}" if pi_val is not None else ", PI no calculado (falta lectura a 10 min)"
                        flash(f"✅ Prueba guardada para S/N **{no_serie_p}** (R40 = {r_40c:.1f} MΩ{pi_txt} → {diag_est}).",
                              "success" if diag_est in ("ACEPTABLE", "EXCELENTE") else "warning")
                        st.rerun()
                    except Exception as e:
                        st.error(f"❌ Error al guardar en BD: {e}")

    with tab_hist_p:
        df_p = obtener_pruebas_aislamiento()
        if df_p.empty:
            st.info("Aún no hay pruebas de aislamiento registradas.")
        else:
            equipos_p = ["Todos"] + sorted(df_p["equipo"].dropna().astype(str).str.strip().unique().tolist())
            equipo_f = st.selectbox("Filtrar por S/N:", equipos_p, key="f_aisla_eq")
            df_p_f = df_p if equipo_f == "Todos" else df_p[df_p["equipo"].astype(str).str.strip() == equipo_f]

            st.dataframe(df_p_f, use_container_width=True)

            df_graf_p = df_p_f.dropna(subset=["r_40c_mohm"]).sort_values("fecha_hora")
            if not df_graf_p.empty:
                fig_aisla = px.line(
                    df_graf_p, x="fecha_hora", y="r_40c_mohm", color="equipo", markers=True,
                    log_y=True, title="Tendencia de Resistencia de Aislamiento corregida a 40 °C (MΩ, escala log)"
                )
                fig_aisla.add_hline(y=UMBRALES["aisl_r40_alerta"], line_dash="dash", line_color="#eab308", annotation_text="Alerta (5 MΩ)")
                fig_aisla.add_hline(y=UMBRALES["aisl_r40_crit"], line_dash="dash", line_color="#ef4444", annotation_text="Crítico (1 MΩ)")
                st.plotly_chart(fig_aisla, use_container_width=True)

            df_pi = df_p_f.dropna(subset=["pi"]).sort_values("fecha_hora")
            if not df_pi.empty:
                fig_pi = px.line(df_pi, x="fecha_hora", y="pi", color="equipo", markers=True, title="Índice de Polarización (PI)")
                fig_pi.add_hline(y=UMBRALES["aisl_pi_min"], line_dash="dash", line_color="#eab308", annotation_text="Mínimo recomendado (2.0)")
                st.plotly_chart(fig_pi, use_container_width=True)


# =========================================================
# 8. MI PERFIL
# =========================================================
elif opcion == "Mi Perfil":
    st.title("👤 Configuración de Perfil")
    st.write(f"**Nombre Actual:** {st.session_state.usuario_actual}")
    st.write(f"**Usuario:** {st.session_state.username_actual}")
    st.write(f"**Rol:** {st.session_state.rol_actual}")

    st.subheader("Cambiar Contraseña")
    with st.form("form_cambiar_pass", clear_on_submit=True):
        pass_actual = st.text_input("Contraseña Actual", type="password")
        pass_nueva = st.text_input("Nueva Contraseña", type="password")
        pass_confirm = st.text_input("Confirmar Nueva Contraseña", type="password")
        btn_pass = st.form_submit_button("Actualizar Contraseña")

        if btn_pass:
            if not pass_actual or not pass_nueva or not pass_confirm:
                st.warning("Por favor completa todos los campos.")
            elif pass_nueva != pass_confirm:
                st.error("La nueva contraseña y su confirmación no coinciden.")
            elif validar_password(pass_nueva):
                st.error(validar_password(pass_nueva))
            else:
                with engine.connect() as conn:
                    user_db = conn.execute(text("SELECT password_hash FROM usuarios WHERE username = :u;"), {"u": st.session_state.username_actual}).fetchone()

                if user_db and check_password(pass_actual, user_db.password_hash):
                    with engine.begin() as conn:
                        conn.execute(text("UPDATE usuarios SET password_hash = :p WHERE username = :u;"), {"p": hash_password(pass_nueva), "u": st.session_state.username_actual})
                    st.success("✅ Contraseña actualizada correctamente.")
                else:
                    st.error("❌ La contraseña actual es incorrecta.")


# =========================================================
# 9. GESTIÓN DE USUARIOS (ADMIN)
# =========================================================
elif opcion == "Gestión de Usuarios":
    if not es_admin():
        st.error("🚫 No tienes permisos para acceder a este módulo.")
        st.stop()

    st.title("👥 Gestión de Usuarios y Permisos")
    tab_crear, tab_listar = st.tabs(["➕ Crear Nuevo Usuario", "📋 Usuarios Registrados"])

    with tab_crear:
        with st.form("form_crear_usuario", clear_on_submit=True):
            c1, c2 = st.columns(2)
            with c1:
                nuevo_username = st.text_input("Nombre de Usuario", placeholder="ej. jperez").strip().lower()
                nombre_completo = st.text_input("Nombre Completo", placeholder="ej. Juan Pérez")
            with c2:
                nuevo_pass = st.text_input("Contraseña Temporal", type="password")
                rol_seleccionado = st.selectbox("Rol", ["tecnico", "operador", "admin"])

            btn_crear = st.form_submit_button("Guardar Usuario")
            if btn_crear:
                if not nuevo_username or not nuevo_pass or not nombre_completo:
                    st.warning("⚠️ Todos los campos son obligatorios.")
                elif validar_password(nuevo_pass):
                    st.error(validar_password(nuevo_pass))
                else:
                    try:
                        pass_hash = hash_password(nuevo_pass)
                        with engine.begin() as conn:
                            user_exists = conn.execute(text("SELECT COUNT(*) FROM usuarios WHERE username = :u;"), {"u": nuevo_username}).scalar()
                            if user_exists > 0:
                                st.error(f"❌ El usuario '{nuevo_username}' ya existe.")
                            else:
                                conn.execute(
                                    text("INSERT INTO usuarios (username, password_hash, nombre, rol) VALUES (:u, :p, :n, :r);"),
                                    {"u": nuevo_username, "p": pass_hash, "n": nombre_completo, "r": rol_seleccionado}
                                )
                                st.success(f"✅ Usuario **{nuevo_username}** creado exitosamente.")
                    except Exception as err:
                        st.error(f"Error al guardar: {err}")

    with tab_listar:
        try:
            with engine.connect() as conn:
                df_usr = pd.read_sql(
                    text("SELECT id, username, nombre, rol, activo, intentos_fallidos, bloqueado_hasta FROM usuarios ORDER BY id ASC;"),
                    conn
                )
            st.dataframe(df_usr, use_container_width=True)

            st.markdown("---")
            st.subheader("🔧 Administrar usuario")
            usuario_obj = st.selectbox("Usuario:", df_usr["username"].tolist(), key="sel_usuario_admin")
            fila_u = df_usr[df_usr["username"] == usuario_obj].iloc[0]
            es_activo = bool(fila_u["activo"]) if pd.notna(fila_u["activo"]) else True
            es_propio = usuario_obj == st.session_state.get("username_actual")

            col_u1, col_u2, col_u3 = st.columns(3)

            with col_u1:
                st.markdown("**Desbloquear cuenta**")
                if st.button("🔓 Desbloquear", key="btn_unlock", use_container_width=True):
                    with engine.begin() as conn:
                        conn.execute(text("UPDATE usuarios SET intentos_fallidos = 0, bloqueado_hasta = NULL WHERE username = :u;"), {"u": usuario_obj})
                    flash(f"🔓 Cuenta de {usuario_obj} desbloqueada.")
                    st.rerun()

            with col_u2:
                st.markdown("**Resetear contraseña**")
                with st.form("form_reset_pass", clear_on_submit=True):
                    nueva_temp = st.text_input("Nueva contraseña temporal", type="password")
                    if st.form_submit_button("🔑 Resetear", use_container_width=True):
                        error_pw = validar_password(nueva_temp)
                        if error_pw:
                            st.error(error_pw)
                        else:
                            with engine.begin() as conn:
                                conn.execute(
                                    text("UPDATE usuarios SET password_hash = :p, intentos_fallidos = 0, bloqueado_hasta = NULL WHERE username = :u;"),
                                    {"p": hash_password(nueva_temp), "u": usuario_obj}
                                )
                            st.success(f"✅ Contraseña de {usuario_obj} restablecida.")

            with col_u3:
                st.markdown("**Activar / Desactivar**")
                if es_propio:
                    st.info("No puedes desactivar tu propia cuenta.")
                else:
                    etiqueta = "⛔ Desactivar" if es_activo else "✅ Activar"
                    if st.button(etiqueta, key="btn_toggle_activo", use_container_width=True):
                        with engine.begin() as conn:
                            conn.execute(text("UPDATE usuarios SET activo = :a WHERE username = :u;"), {"a": (not es_activo), "u": usuario_obj})
                        flash(f"Usuario {usuario_obj} {'desactivado' if es_activo else 'activado'}.")
                        st.rerun()
        except Exception as err:
            st.error(f"Error al consultar usuarios: {err}")
