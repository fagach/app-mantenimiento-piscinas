const ID_HOJA = '17mJzwtSi_O-kgCNeVTrPV8ca8gXCRQAL_qFaREYFuA0';
const NOMBRE_PESTANA = 'Visitas';
const ID_CARPETA_FOTOS = '12_xXfNkxk2dmDukZXPbErccgbaHwZAru';

const ID_CLIENTE_OAUTH =
  '487769683106-m3ofsngsbmbpk0akjtvbmbnhdjml4pgb.apps.googleusercontent.com';


function respuestaJSON_(datos) {
  return ContentService
    .createTextOutput(JSON.stringify(datos))
    .setMimeType(ContentService.MimeType.JSON);
}

function doGet(e) {
  if (e && e.parameter && e.parameter.selector === '1') {
    return HtmlService.createHtmlOutputFromFile('Selector')
      .setXFrameOptionsMode(HtmlService.XFrameOptionsMode.ALLOWALL);
  }

  return HtmlService.createHtmlOutputFromFile('Puente')
    .setXFrameOptionsMode(HtmlService.XFrameOptionsMode.ALLOWALL);
}

function verificarUsuario_(idToken) {
  if (!idToken) {
    throw new Error('Falta el token de inicio de sesión.');
  }

  const url =
    'https://oauth2.googleapis.com/tokeninfo?id_token=' +
    encodeURIComponent(idToken);

  const respuesta = UrlFetchApp.fetch(url, {
    muteHttpExceptions: true
  });

//const codigoHTTP = respuesta.getResponseCode();
//const detalleRespuesta = respuesta.getContentText();

//Logger.log('Código HTTP de Google: ' + codigoHTTP);
//Logger.log('Respuesta de Google: ' + detalleRespuesta);

//if (codigoHTTP !== 200) {
//  throw new Error('No se pudo verificar el inicio de sesión de Google.');
//}

 if (respuesta.getResponseCode() !== 200) {
   throw new Error('No se pudo verificar el inicio de sesión de Google.');
 }

  const identidad = JSON.parse(respuesta.getContentText());

  if (identidad.aud !== ID_CLIENTE_OAUTH) {
    throw new Error('El inicio de sesión no corresponde a esta aplicación.');
  }

  if (String(identidad.email_verified) !== 'true') {
    throw new Error('La cuenta de Google no está verificada.');
  }

  const correo = String(identidad.email || '')
    .trim()
    .toLowerCase();

  // Consultar la lista central de usuarios autorizados.
  const usuario = obtenerUsuarioAutorizado_(correo);

  return usuario;
}



function consultarPerfilUsuario_(idToken) {
  try {
    if (!idToken) {
      throw new Error('Falta la identificación de Google.');
    }

    const usuario = verificarUsuario_(idToken);

    return {
      ok: true,
      correo: usuario.correo,
      nombre: usuario.nombre,
      perfil: usuario.perfil
    };

  } catch (error) {
    return {
      ok: false,
      error: error.message || String(error)
    };
  }
}

function consultarCarpetaFotos_(usuario) {
  if (!usuario || usuario.perfil !== 'Administrador') {
    throw new Error('Solo un administrador puede consultar la autorización.');
  }

  const carpetaId = PropertiesService
    .getScriptProperties()
    .getProperty('CARPETA_FOTOS_AUTORIZADA');

  const autorizada = carpetaId === ID_CARPETA_FOTOS;
  let nombre = '';

  if (autorizada) {
    const carpeta = Drive.Files.get(carpetaId, {
      fields: 'id,name'
    });
    nombre = carpeta.name;
  }

  return {
    ok: true,
    autorizada: autorizada,
    nombre: nombre
  };
}



// -----------------------------------------------------------------------------
// SESIONES PROPIAS DE LA PWA
// La PWA conserva este identificador temporal; nunca conserva el idToken Google.
// Duración aprobada: 12 horas. El usuario autorizado se vuelve a consultar
// en cada operación protegida.
// -----------------------------------------------------------------------------
const DURACION_SESION_MS = 12 * 60 * 60 * 1000;
const PREFIJO_SESION = 'SESION_PWA_';

function hashSesion_(token) {
  const bytes = Utilities.computeDigest(
    Utilities.DigestAlgorithm.SHA_256,
    String(token),
    Utilities.Charset.UTF_8
  );
  return bytes.map(b => ('0' + ((b + 256) % 256).toString(16)).slice(-2)).join('');
}

function limpiarSesionesExpiradas_() {
  const props = PropertiesService.getScriptProperties();
  const todas = props.getProperties();
  const ahora = Date.now();
  Object.keys(todas).forEach(clave => {
    if (!clave.startsWith(PREFIJO_SESION)) return;
    try {
      const registro = JSON.parse(todas[clave]);
      if (!registro.expira || Number(registro.expira) <= ahora) {
        props.deleteProperty(clave);
      }
    } catch (e) {
      props.deleteProperty(clave);
    }
  });
}

function crearSesion_(idToken) {
  // El token de Google se usa solo para establecer la sesión inicial.
  const usuario = verificarUsuario_(idToken);
  const tokenSesion = Utilities.getUuid() + Utilities.getUuid() + Utilities.getUuid();
  const ahora = Date.now();
  const registro = {
    correo: usuario.correo,
    creado: ahora,
    expira: ahora + DURACION_SESION_MS
  };
  const bloqueo = LockService.getScriptLock();
  bloqueo.waitLock(10000);
  try {
    limpiarSesionesExpiradas_();
    PropertiesService.getScriptProperties().setProperty(
      PREFIJO_SESION + hashSesion_(tokenSesion),
      JSON.stringify(registro)
    );
  } finally {
    bloqueo.releaseLock();
  }
  return {
    ok: true,
    sessionToken: tokenSesion,
    expira: registro.expira,
    correo: usuario.correo,
    nombre: usuario.nombre,
    perfil: usuario.perfil
  };
}

function validarSesion_(tokenSesion) {
  if (!tokenSesion || typeof tokenSesion !== 'string') {
    throw new Error('La sesión no está disponible. Inicia sesión con Google.');
  }
  const clave = PREFIJO_SESION + hashSesion_(tokenSesion);
  const props = PropertiesService.getScriptProperties();
  const contenido = props.getProperty(clave);
  if (!contenido) {
    throw new Error('La sesión venció o fue cerrada. Inicia sesión con Google.');
  }

  let registro;
  try {
    registro = JSON.parse(contenido);
  } catch (e) {
    props.deleteProperty(clave);
    throw new Error('La sesión no es válida. Inicia sesión con Google.');
  }
  const vencimiento = Number(registro.expira);
  if (!Number.isFinite(vencimiento) || vencimiento <= Date.now()) {
    props.deleteProperty(clave);
    throw new Error('La sesión venció. Inicia sesión con Google.');
  }
  if (!registro.correo) {
    props.deleteProperty(clave);
    throw new Error('La sesión no es válida. Inicia sesión con Google.');
  }

  // Verifica estado, perfil y existencia actual del usuario en cada operación.
  // Si la cuenta fue retirada, se revoca la sesión. Si falla temporalmente
  // la lectura de la hoja por un problema técnico, se conserva para reintentar.
  try {
    return obtenerUsuarioAutorizado_(registro.correo);
  } catch (e) {
    const mensaje = String(e && e.message ? e.message : e);
    const esRevocacion =
      mensaje === 'La cuenta no está autorizada.' ||
      mensaje === 'El correo aparece duplicado en Usuarios Autorizados.' ||
      mensaje === 'El usuario no tiene nombre asignado.' ||
      mensaje === 'La cuenta está inactiva.' ||
      mensaje === 'El perfil del usuario no es válido.';

    if (esRevocacion) {
      props.deleteProperty(clave);
      throw new Error('La cuenta ya no está autorizada. Inicia sesión nuevamente si fue reactivada.');
    }

    throw e;
  }
}

function cerrarSesion_(tokenSesion) {
  if (!tokenSesion || typeof tokenSesion !== 'string') {
    return { ok: true, cerrada: true };
  }
  PropertiesService.getScriptProperties().deleteProperty(
    PREFIJO_SESION + hashSesion_(tokenSesion)
  );
  return { ok: true, cerrada: true };
}

// Las acciones normales aceptan la nueva sesión. Se mantiene temporalmente
// el idToken para que la versión actual de la PWA siga funcionando durante
// la transición; las acciones del Picker continúan usando Google OAuth.
function obtenerUsuarioSolicitud_(solicitud) {
  if (solicitud && solicitud.sessionToken) {
    return validarSesion_(solicitud.sessionToken);
  }
  if (solicitud && solicitud.idToken) {
    return verificarUsuario_(solicitud.idToken);
  }
  throw new Error('La sesión no está disponible. Inicia sesión con Google.');
}

function doPost(e) {
  try {
    if (!e || !e.postData || !e.postData.contents) {
      throw new Error('No se recibieron datos.');
    }
    const datos = JSON.parse(e.postData.contents);
    if (!datos || !datos.accion) throw new Error('Solicitud no válida.');

    if (datos.accion === 'crearSesion') {
      return respuestaJSON_(crearSesion_(datos.idToken));
    }
    if (datos.accion === 'validarSesion') {
      const usuario = validarSesion_(datos.sessionToken);
      return respuestaJSON_({
        ok: true, valida: true, correo: usuario.correo,
        nombre: usuario.nombre, perfil: usuario.perfil
      });
    }
    if (datos.accion === 'cerrarSesion') {
      return respuestaJSON_(cerrarSesion_(datos.sessionToken));
    }

    // El Picker necesita un token OAuth de Google y conserva su flujo separado.
    if (datos.accion === 'obtenerTokenPicker') {
      const usuarioPicker = verificarUsuario_(datos.idToken);
      if (usuarioPicker.perfil !== 'Administrador') {
        throw new Error('Solo un administrador puede autorizar la carpeta.');
      }
      return respuestaJSON_({ ok: true, token: ScriptApp.getOAuthToken() });
    }
    if (datos.accion === 'confirmarCarpetaPicker') {
      return respuestaJSON_(confirmarCarpetaPicker(datos.idToken, datos.carpetaId));
    }

    const usuario = obtenerUsuarioSolicitud_(datos);
    if (datos.accion === 'reservarIdFoto') {
      return respuestaJSON_({
        ok: true,
        idArchivo: reservarIdFotoDrive_()
      });
    }
    if (datos.accion === 'consultarPerfil') {
      return respuestaJSON_({
        ok: true, correo: usuario.correo,
        nombre: usuario.nombre, perfil: usuario.perfil
      });
    }
    if (datos.accion === 'consultarCarpetaFotos') {
      return respuestaJSON_(consultarCarpetaFotos_(usuario));
    }
    if (datos.accion === 'guardarFoto') {
      const foto = guardarFotoDrive_(
        datos.datosBase64,
        datos.nombreOriginal,
        datos.tipoMime,
        datos.idArchivo
      );
      return respuestaJSON_({ ok: true, guardado: true, foto: foto });
    }
    if (datos.accion === 'guardarVisita') {
      return respuestaJSON_(registrarVisitaCompleta_(datos.visita, usuario));
    }
    if (datos.accion === 'consultarUltimasVisitas') {
      return respuestaJSON_(consultarUltimasVisitas_(datos.cliente));
    }
    if (datos.accion === 'listarOperadoresCollage') {
      return respuestaJSON_(listarOperadoresCollage_());
    }
    if (datos.accion === 'buscarFotosCollage') {
      return respuestaJSON_(buscarFotosCollage_(
        datos.fechaDesde, datos.fechaHasta, datos.operador
      ));
    }
    if (datos.accion === 'obtenerMiniaturasCollage') {
      return respuestaJSON_(obtenerMiniaturasCollage_(datos.ids));
    }
    throw new Error('Tipo de operación no reconocido.');
  } catch (error) {
    return respuestaJSON_({
      ok: false, guardado: false,
      error: error.message || String(error)
    });
  }
}
function procesarVisitaDesdePuente_(datos) {
  try {
    const usuario = obtenerUsuarioSolicitud_(datos);
    const visita = datos.visita || datos;
    return registrarVisitaCompleta_(visita, usuario);
  } catch (error) {
    return { ok: false, guardado: false, error: error.message || String(error) };
  }
}
// Diagnóstico de solo lectura: comprueba el acceso a la hoja definitiva 'Visitas'.
function comprobarAccesoHoja_() {
  const hoja = SpreadsheetApp
    .openById(ID_HOJA)
    .getSheetByName(NOMBRE_PESTANA);

  if (!hoja) {
    throw new Error('No se encontró la pestaña Visitas.');
  }

  return {
    ok: true,
    hoja: hoja.getName(),
    filas: hoja.getLastRow()
  };
}


const ID_ARCHIVO_USUARIOS =
  '13jcUdM7G0CrBq5t_KgUpME3TEXnheofY1PlC4rIOOD8';

const PESTANA_USUARIOS = 'Usuarios Autorizados';

// Diagnóstico de solo lectura de la lista de usuarios autorizados.
function probarLecturaUsuariosAutorizados() {
  const resultado = Sheets.Spreadsheets.Values.get(
    ID_ARCHIVO_USUARIOS,
    `${PESTANA_USUARIOS}!A2:D`
  );

  const usuarios = resultado.values || [];

  const validos = usuarios.filter(fila =>
    fila[0] && fila[1] && fila[2] && fila[3]
  );

  Logger.log('Usuarios encontrados: ' + usuarios.length);
  Logger.log('Usuarios con datos completos: ' + validos.length);

  return {
    ok: true,
    encontrados: usuarios.length,
    completos: validos.length
  };
}

// Diagnóstico de solo lectura: cuenta usuarios por estado y perfil.
function probarPerfilesUsuarios() {
  const resultado = Sheets.Spreadsheets.Values.get(
    ID_ARCHIVO_USUARIOS,
    `${PESTANA_USUARIOS}!A2:D`
  );

  const filas = resultado.values || [];

  const resumen = {
    total: 0,
    activos: 0,
    inactivos: 0,
    administradores: 0,
    operadores: 0,
    errores: 0
  };

  filas.forEach(fila => {
    if (!fila[0] && !fila[1] && !fila[2] && !fila[3]) return;

    resumen.total++;

    const correo = String(fila[0] || '').trim();
    const nombre = String(fila[1] || '').trim();
    const estado = String(fila[2] || '').trim().toLowerCase();
    const perfil = String(fila[3] || '').trim().toLowerCase();

    if (!correo || !nombre) {
      resumen.errores++;
      return;
    }

    if (estado === 'activo') resumen.activos++;
    else if (estado === 'inactivo') resumen.inactivos++;
    else resumen.errores++;

    if (perfil === 'administrador') resumen.administradores++;
    else if (perfil === 'operador') resumen.operadores++;
    else resumen.errores++;
  });

  Logger.log(JSON.stringify(resumen));

  return resumen;
}

function obtenerUsuarioAutorizado_(correo) {
  const correoBuscado = String(correo || '')
    .trim()
    .toLowerCase();

  if (!correoBuscado) {
    throw new Error('No se recibió un correo electrónico.');
  }

  const resultado = Sheets.Spreadsheets.Values.get(
    ID_ARCHIVO_USUARIOS,
    `${PESTANA_USUARIOS}!A2:D`
  );

  const filas = resultado.values || [];

  const coincidencias = filas.filter(fila =>
    String(fila[0] || '').trim().toLowerCase() === correoBuscado
  );

  if (coincidencias.length === 0) {
    throw new Error('La cuenta no está autorizada.');
  }

  if (coincidencias.length > 1) {
    throw new Error('El correo aparece duplicado en Usuarios Autorizados.');
  }

  const fila = coincidencias[0];

  const nombre = String(fila[1] || '').trim();
  const estado = String(fila[2] || '').trim().toLowerCase();
  const perfil = String(fila[3] || '').trim().toLowerCase();

  if (!nombre) {
    throw new Error('El usuario no tiene nombre asignado.');
  }

  if (estado !== 'activo') {
    throw new Error('La cuenta está inactiva.');
  }

  if (!['administrador', 'operador'].includes(perfil)) {
    throw new Error('El perfil del usuario no es válido.');
  }

  return {
    correo: correoBuscado,
    nombre: nombre,
    perfil: perfil === 'administrador'
      ? 'Administrador'
      : 'Operador'
  };
}

function fechaLocalParaSheets_(valor, zonaHoraria) {
  if (!valor) return '';

  const fecha = valor instanceof Date ? valor : new Date(valor);

  if (isNaN(fecha.getTime())) {
    throw new Error('La fecha recibida no es válida.');
  }

  const partes = Utilities.formatDate(
    fecha,
    zonaHoraria,
    'yyyy,M,d,H,m,s,SSS'
  ).split(',').map(Number);

  const [anio, mes, dia, hora, minuto, segundo, milisegundo] = partes;

  return Date.UTC(
    anio,
    mes - 1,
    dia,
    hora,
    minuto,
    segundo,
    milisegundo
  ) / 86400000 + 25569;
}

function registrarVisitaCompleta_(datos, usuario) {
  if (!datos || !datos.id) {
    throw new Error('Falta el identificador de la visita.');
  }

  if (!usuario || !usuario.correo || !usuario.nombre) {
    throw new Error('No se recibió la identidad verificada.');
  }

  const bloqueo = LockService.getScriptLock();
  bloqueo.waitLock(10000);

  try {
    const lectura = Sheets.Spreadsheets.Values.get(
      ID_HOJA,
      `${NOMBRE_PESTANA}!A2:A`
    );

    const ids = (lectura.values || [])
      .map(fila => String(fila[0]));

    if (ids.includes(String(datos.id))) {
      return {
        ok: true,
        guardado: true,
        duplicado: true,
        id: datos.id
      };
    }

    const zonaHoraria = SpreadsheetApp
      .openById(ID_HOJA)
      .getSpreadsheetTimeZone();

    const fila = [[
      datos.id,
      fechaLocalParaSheets_(datos.fecha, zonaHoraria),
      datos.cliente || '',
      usuario.nombre,
      datos.tipo || '',
      datos.aspirada || '',
      datos.cepillada || '',
      datos.limpiezaBordes || '',
      datos.cloro || '',
      datos.pastilla || '',
      datos.floculante || '',
      datos.sal || '',
      datos.limpiezaFiltro || '',
      datos.limpiezaCuba || '',
      datos.limpiezaImpulsor || '',
      datos.bombaMantenimiento || '',
      datos.observaciones || '',
      datos.fotoMantenimiento || '',
      datos.fotoNovedades || '',
      usuario.correo,
      fechaLocalParaSheets_(new Date(), zonaHoraria),
      datos.fechaEXIFMantenimiento || '',
      datos.comparacionFechaFoto || 'NO VERIFICABLE',

      // Nuevos datos GPS: columnas X a AB.
      datos.latitudGPS != null ? datos.latitudGPS : '',
      datos.longitudGPS != null ? datos.longitudGPS : '',
      datos.gpsEstado || 'No disponible',
      datos.precisionGPS != null ? datos.precisionGPS : '',
      datos.fechaGPS || ''
    ]];

    Sheets.Spreadsheets.Values.append(
      { values: fila },
      ID_HOJA,
      `${NOMBRE_PESTANA}!A:AB`,
      {
        valueInputOption: 'USER_ENTERED',
        insertDataOption: 'INSERT_ROWS'
      }
    );

    return {
      ok: true,
      guardado: true,
      duplicado: false,
      id: datos.id
    };

  } finally {
    bloqueo.releaseLock();
  }
}


function normalizarClienteConsulta_(valor) {
  return String(valor || '')
    .trim()
    .normalize('NFD')
    .replace(/[\u0300-\u036f]/g, '')
    .toLocaleLowerCase('es');
}


function consultarUltimasVisitas_(cliente) {
  const clienteBuscado = normalizarClienteConsulta_(cliente);

  if (!clienteBuscado) {
    throw new Error('No se recibió el nombre del cliente.');
  }

  // Lectura exclusiva de las columnas A:Q. No modifica la hoja.
  const respuesta = Sheets.Spreadsheets.Values.get(
    ID_HOJA,
    `${NOMBRE_PESTANA}!A2:Q`,
    { valueRenderOption: 'UNFORMATTED_VALUE' }
  );

  const filas = respuesta.values || [];

  const visitas = filas
    .filter(fila =>
      normalizarClienteConsulta_(fila[2]) === clienteBuscado
    )
    .map(fila => {
      const fechaValor = fila[1];
      const fechaNumero = Number(fechaValor);

      let fecha = '';
      let ordenFecha = 0;

      if (
        fechaValor !== '' &&
        fechaValor != null &&
        Number.isFinite(fechaNumero)
      ) {
        ordenFecha = fechaNumero;

        fecha = Utilities.formatDate(
          new Date((fechaNumero - 25569) * 86400000),
          'UTC',
          "yyyy-MM-dd'T'HH:mm:ss"
        );
      }

      const actividades = [
        [fila[5], 'Aspirada'],
        [fila[6], 'Cepillada'],
        [fila[7], 'Limpieza de bordes'],
        [fila[12], 'Limpieza de filtro'],
        [fila[13], 'Limpieza de cuba'],
        [fila[14], 'Limpieza de impulsor'],
        [fila[15], 'Bajada de nivel']
      ]
        .filter(([valor]) => Boolean(valor))
        .map(([, nombre]) => nombre);

      const productos = [
        ['Cloro', fila[8]],
        ['Pastillas', fila[9]],
        ['Floculante', fila[10]],
        ['Sal', fila[11]]
      ]
        .filter(([, cantidad]) =>
          String(cantidad ?? '').trim() !== ''
        )
        .map(([nombre, cantidad]) => ({
          nombre: nombre,
          cantidad: cantidad
        }));

      return {
        ordenFecha: ordenFecha,
        fecha: fecha,
        actividades: actividades,
        productos: productos,
        observaciones: fila[16] || ''
      };
    })
    .sort((a, b) => b.ordenFecha - a.ordenFecha)
    .slice(0, 5)
    .map(({ ordenFecha, ...visita }) => visita);

  return {
    ok: true,
    visitas: visitas
  };
}




function obtenerTokenPicker(idToken) {
  const usuario = verificarUsuario_(idToken);

  if (usuario.perfil !== 'Administrador') {
    throw new Error('Solo un administrador puede autorizar la carpeta.');
  }

  return ScriptApp.getOAuthToken();
}

function confirmarCarpetaPicker(idToken, carpetaId) {
  const usuario = verificarUsuario_(idToken);

  if (usuario.perfil !== 'Administrador') {
    throw new Error('Solo un administrador puede autorizar la carpeta.');
  }

  if (carpetaId !== ID_CARPETA_FOTOS) {
    throw new Error('La carpeta seleccionada no coincide con la carpeta autorizada.');
  }

  const carpeta = Drive.Files.get(carpetaId, {
    fields: 'id,name,mimeType'
  });

  if (carpeta.mimeType !== 'application/vnd.google-apps.folder') {
    throw new Error('El elemento seleccionado no es una carpeta.');
  }

  PropertiesService.getScriptProperties()
    .setProperty('CARPETA_FOTOS_AUTORIZADA', carpeta.id);

  return {
    ok: true,
    nombre: carpeta.name
  };
}

function reservarIdFotoDrive_() {
  const carpetaAutorizada = PropertiesService
    .getScriptProperties()
    .getProperty('CARPETA_FOTOS_AUTORIZADA');

  if (carpetaAutorizada !== ID_CARPETA_FOTOS) {
    throw new Error(
      'La carpeta de fotografías aún no ha sido autorizada.'
    );
  }

  const respuesta = Drive.Files.generateIds({
    count: 1,
    space: 'drive',
    type: 'files'
  });

  if (!respuesta.ids || !respuesta.ids.length) {
    throw new Error('Google Drive no devolvió un identificador.');
  }

  return respuesta.ids[0];
}


function guardarFotoDrive_(datosBase64, nombreOriginal, tipoMime, idArchivo) {
  const carpetaAutorizada = PropertiesService
    .getScriptProperties()
    .getProperty('CARPETA_FOTOS_AUTORIZADA');

  if (carpetaAutorizada !== ID_CARPETA_FOTOS) {
    throw new Error(
      'La carpeta de fotografías aún no ha sido autorizada por un administrador.'
    );
  }

  if (!datosBase64 || !nombreOriginal || !tipoMime) {
    throw new Error('Faltan datos de la fotografía.');
  }

  if (!/^image\/(jpeg|png|webp|heic|heif)$/i.test(tipoMime)) {
    throw new Error('El formato de imagen no está permitido.');
  }

  const partes = datosBase64.match(/^data:[^;]+;base64,(.+)$/);

  if (!partes) {
    throw new Error('El formato de la fotografía no es válido.');
  }

  const contenido = Utilities.base64Decode(partes[1]);
  const archivo = Utilities.newBlob(
    contenido,
    tipoMime,
    nombreOriginal
  );

  const metadatos = {
    name: nombreOriginal,
    mimeType: tipoMime,
    parents: [ID_CARPETA_FOTOS]
  };

  // El ID reservado permite reintentar la misma foto sin crear duplicados.
  // Se mantiene opcional para compatibilidad con la versión actual de la PWA.
  if (idArchivo) {
    metadatos.id = idArchivo;
  }

  let creado;

  try {
    creado = Drive.Files.create(
      metadatos,
      archivo,
      {
        fields: 'id,name,mimeType,parents,webViewLink'
      }
    );
  } catch (error) {
    if (!idArchivo) {
      throw error;
    }

    // Si el primer intento sí creó el archivo pero se perdió la respuesta,
    // comprobar el ID reservado antes de informar un fallo.
    let existente;

    try {
      existente = Drive.Files.get(idArchivo, {
        fields: 'id,name,mimeType,parents,webViewLink,trashed'
      });
    } catch (errorLectura) {
      throw error;
    }

    if (
      existente.trashed ||
      !existente.parents ||
      !existente.parents.includes(ID_CARPETA_FOTOS) ||
      existente.mimeType !== tipoMime
    ) {
      throw new Error(
        'No se pudo verificar la fotografía previamente guardada.'
      );
    }

    creado = existente;
  }

  return {
    id: creado.id,
    nombre: creado.name,
    enlace: creado.webViewLink
  };
}


/**
 * Fotografías y collage.
 * Consulta la fecha de visita (columna B), operador (D) y enlaces de fotos (R:S).
 * No modifica la hoja ni los archivos originales.
 */
function extraerIdArchivoFoto_(enlace) {
  const valor = String(enlace || '').trim();
  if (!valor) return '';
  let coincidencia = valor.match(/\/file\/d\/([a-zA-Z0-9_-]+)/);
  if (!coincidencia) coincidencia = valor.match(/[?&]id=([a-zA-Z0-9_-]+)/);
  return coincidencia ? coincidencia[1] : '';
}

function validarFechaCollage_(valor, etiqueta) {
  const texto = String(valor || '');
  if (!/^\d{4}-\d{2}-\d{2}$/.test(texto)) {
    throw new Error('La fecha ' + etiqueta + ' no es válida.');
  }
  const partes = texto.split('-').map(Number);
  const fechaUTC = Date.UTC(partes[0], partes[1] - 1, partes[2]);
  if (new Date(fechaUTC).toISOString().slice(0, 10) !== texto) {
    throw new Error('La fecha ' + etiqueta + ' no existe.');
  }
  return fechaUTC / 86400000 + 25569;
}

function listarOperadoresCollage_() {
  const respuesta = Sheets.Spreadsheets.Values.get(
    ID_ARCHIVO_USUARIOS,
    PESTANA_USUARIOS + '!A2:D'
  );
  const filas = respuesta.values || [];
  const nombres = new Map();

  filas.forEach(fila => {
    const nombre = String(fila[1] || '').trim();
    const estado = String(fila[2] || '').trim().toLowerCase();
    const perfil = String(fila[3] || '').trim().toLowerCase();

    if (!nombre || estado !== 'activo' || perfil !== 'operador') return;
    const clave = normalizarNombreConsultaCollage_(nombre);
    if (clave && !nombres.has(clave)) nombres.set(clave, nombre);
  });

  return {
    ok: true,
    operadores: Array.from(nombres.values()).sort((a, b) => a.localeCompare(b, 'es'))
  };
}

function buscarFotosCollage_(fechaDesde, fechaHasta, operador) {
  const inicio = validarFechaCollage_(fechaDesde, 'inicial');
  const fin = validarFechaCollage_(fechaHasta, 'final');
  if (fin < inicio) {
    throw new Error('La fecha final no puede ser anterior a la fecha inicial.');
  }

  const operadorBuscado = normalizarNombreConsultaCollage_(operador);
  const finExclusivo = fin + 1;

  const respuesta = Sheets.Spreadsheets.Values.get(
    ID_HOJA,
    `${NOMBRE_PESTANA}!A2:S`,
    { valueRenderOption: 'UNFORMATTED_VALUE' }
  );

  const filas = respuesta.values || [];
  const fotos = [];

  filas.forEach(fila => {
    const fechaNumero = Number(fila[1]);
    if (!Number.isFinite(fechaNumero) || fechaNumero < inicio || fechaNumero >= finExclusivo) return;

    const nombreOperador = String(fila[3] || '').trim();
    if (operadorBuscado && normalizarNombreConsultaCollage_(nombreOperador) !== operadorBuscado) return;

    const fecha = Utilities.formatDate(
      new Date((fechaNumero - 25569) * 86400000),
      'UTC',
      'yyyy-MM-dd'
    );

    [
      { enlace: fila[17], tipo: 'Mantenimiento' },
      { enlace: fila[18], tipo: 'Novedades' }
    ].forEach(item => {
      const id = extraerIdArchivoFoto_(item.enlace);
      if (!id) return;
      fotos.push({
        id: id,
        fecha: fecha,
        cliente: String(fila[2] || ''),
        operador: nombreOperador,
        tipo: item.tipo
      });
    });
  });

  fotos.sort((a, b) => b.fecha.localeCompare(a.fecha) || a.cliente.localeCompare(b.cliente, 'es'));
  return { ok: true, total: fotos.length, fotos: fotos };
}

function normalizarNombreConsultaCollage_(valor) {
  return String(valor || '')
    .trim()
    .normalize('NFD')
    .replace(/[\u0300-\u036f]/g, '')
    .toLocaleLowerCase('es');
}

function obtenerMiniaturasCollage_(ids) {
  if (!Array.isArray(ids) || ids.length === 0 || ids.length > 6) {
    throw new Error('Solicita un grupo de entre 1 y 6 fotografías.');
  }

  const carpetaAutorizada = PropertiesService
    .getScriptProperties()
    .getProperty('CARPETA_FOTOS_AUTORIZADA');

  if (carpetaAutorizada !== ID_CARPETA_FOTOS) {
    throw new Error('La carpeta de fotografías aún no está autorizada.');
  }

  const miniaturas = ids.map(idValor => {
    const id = String(idValor || '');
    if (!/^[a-zA-Z0-9_-]{20,}$/.test(id)) {
      return { id: id, ok: false, error: 'Identificador de fotografía no válido.' };
    }

    try {
      const metadata = Drive.Files.get(id, {
        fields: 'id,mimeType,parents,trashed'
      });

      if (
        metadata.trashed ||
        !metadata.parents ||
        !metadata.parents.includes(ID_CARPETA_FOTOS) ||
        !String(metadata.mimeType || '').startsWith('image/')
      ) {
        throw new Error('La fotografía no pertenece a la carpeta autorizada.');
      }

      const miniatura = DriveApp.getFileById(id).getThumbnail();
      if (!miniatura) {
        throw new Error('Google Drive no proporcionó una miniatura para esta fotografía.');
      }

      const mime = miniatura.getContentType() || 'image/jpeg';
      return {
        id: id,
        ok: true,
        mime: mime,
        base64: Utilities.base64Encode(miniatura.getBytes())
      };
    } catch (error) {
      return {
        id: id,
        ok: false,
        error: error.message || String(error)
      };
    }
  });

  return { ok: true, miniaturas: miniaturas };
}

function procesarSolicitudDesdePuente(solicitud) {
  try {
    if (!solicitud || !solicitud.accion) throw new Error('Solicitud no válida.');

    if (solicitud.accion === 'crearSesion') {
      return crearSesion_(solicitud.idToken);
    }
    if (solicitud.accion === 'validarSesion') {
      const usuario = validarSesion_(solicitud.sessionToken);
      return {
        ok: true, valida: true, correo: usuario.correo,
        nombre: usuario.nombre, perfil: usuario.perfil
      };
    }
    if (solicitud.accion === 'cerrarSesion') {
      return cerrarSesion_(solicitud.sessionToken);
    }

    // Estas dos operaciones permanecen ligadas a OAuth de Google para Picker.
    if (solicitud.accion === 'obtenerTokenPicker') {
      const usuarioPicker = verificarUsuario_(solicitud.idToken);
      if (usuarioPicker.perfil !== 'Administrador') {
        throw new Error('Solo un administrador puede autorizar la carpeta.');
      }
      return { ok: true, token: ScriptApp.getOAuthToken() };
    }
    if (solicitud.accion === 'confirmarCarpetaPicker') {
      return confirmarCarpetaPicker(solicitud.idToken, solicitud.carpetaId);
    }

    const usuario = obtenerUsuarioSolicitud_(solicitud);
    if (solicitud.accion === 'reservarIdFoto') {
      return {
        ok: true,
        idArchivo: reservarIdFotoDrive_()
      };
    }
    if (solicitud.accion === 'consultarPerfil') {
      return {
        ok: true, correo: usuario.correo,
        nombre: usuario.nombre, perfil: usuario.perfil
      };
    }
    if (solicitud.accion === 'consultarCarpetaFotos') {
      return consultarCarpetaFotos_(usuario);
    }
    if (solicitud.accion === 'guardarFoto') {
      const foto = guardarFotoDrive_(
        solicitud.datosBase64,
        solicitud.nombreOriginal,
        solicitud.tipoMime,
        solicitud.idArchivo
      );
      return { ok: true, guardado: true, foto: foto };
    }
    if (solicitud.accion === 'guardarVisita') {
      return registrarVisitaCompleta_(solicitud.visita, usuario);
    }
    if (solicitud.accion === 'consultarUltimasVisitas') {
      return consultarUltimasVisitas_(solicitud.cliente);
    }
    if (solicitud.accion === 'listarOperadoresCollage') {
      return listarOperadoresCollage_();
    }
    if (solicitud.accion === 'buscarFotosCollage') {
      return buscarFotosCollage_(
        solicitud.fechaDesde, solicitud.fechaHasta, solicitud.operador
      );
    }
    if (solicitud.accion === 'obtenerMiniaturasCollage') {
      return obtenerMiniaturasCollage_(solicitud.ids);
    }
    throw new Error('Operación no reconocida.');
  } catch (error) {
    return { ok: false, guardado: false, error: error.message || String(error) };
  }
}

function autorizarSolicitudExterna() {
  const respuesta = UrlFetchApp.fetch(
    'https://www.google.com/generate_204'
  );

  Logger.log('Solicitud externa completada. Código HTTP: ' +
    respuesta.getResponseCode());
}

function comprobarAccesoArchivoUsuarios() {
  const archivo = Sheets.Spreadsheets.get(ID_ARCHIVO_USUARIOS);

  Logger.log('Archivo: ' + archivo.properties.title);

  Logger.log(
    'Pestañas: ' +
    archivo.sheets.map(hoja => hoja.properties.title).join(', ')
  );
}

function probarConversionFechaLocal() {
  const zonaHoraria = SpreadsheetApp
    .openById(ID_HOJA)
    .getSpreadsheetTimeZone();

  const fechaUTC = '2026-11-22T11:07:30.272Z';

  const resultado = fechaLocalParaSheets_(
    fechaUTC,
    zonaHoraria
  );

  const esperado = Utilities.formatDate(
    new Date(fechaUTC),
    zonaHoraria,
    'yyyy-MM-dd HH:mm:ss.SSS'
  );

  Logger.log('Zona horaria: ' + zonaHoraria);
  Logger.log('Hora esperada en Ecuador: ' + esperado);
  Logger.log('Número de fecha para Sheets: ' + resultado);
}

function diagnosticarArchivoUsuariosDrive() {
  const archivo = Drive.Files.get(
    ID_ARCHIVO_USUARIOS,
    {
      fields: 'id,name,mimeType,trashed,parents'
    }
  );

  Logger.log(JSON.stringify(archivo, null, 2));
}

function diagnosticarIdentidadEjecucion() {
  Logger.log('Usuario efectivo: ' + Session.getEffectiveUser().getEmail());
  Logger.log('Usuario activo: ' + Session.getActiveUser().getEmail());
  Logger.log('Zona horaria: ' + Session.getScriptTimeZone());
}

function buscarArchivoUsuariosDrive() {
  const resultado = Drive.Files.list({
    q: "name = 'Piscinas Mantenimiento' and trashed = false",
    fields: 'files(id,name,mimeType,webViewLink)',
    pageSize: 20
  });

  Logger.log(JSON.stringify(resultado.files, null, 2));
}