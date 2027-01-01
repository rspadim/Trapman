// Spanish letters, for the parts of the group that write Spanish (TRAP_LANGUAGE=es).
// Same form as letters.js; placeholders are filled in later.
import { list } from './letters.js';

const words = (s) => s.trim().split(/\s+/);

const AFFAIRS = {
  access: list(`
Acceso del turno de fin de semana
El turno de fin de semana en {town} no puede entrar en {sys}. Las cuentas nuevas se cerraron
antes que las antiguas.
Pedí que las antiguas quedaran abiertas hasta el lunes; {who} se está encargando. ¿Cuánta gente
hay en ese turno?
Tres. Dos ya entran desde la mañana; a la tercera aún le piden un código que no llega a nadie.
El código va al teléfono antiguo. Si me pasas el número nuevo, lo arreglo en cinco minutos.
Lo envié por mensaje. {who} está allí hasta las seis; puede probarlo.

La contraseña compartida volvió a aparecer
Dos personas en {town} entran en {sys} con la misma contraseña, porque la segunda cuenta nunca
se abrió.
Esto no puede seguir así. ¿Me dices quiénes son? Pediré la segunda cuenta hoy.
Uno es {who}; el otro, el compañero de la mesa de al lado. Usarán la contraseña compartida
hasta que la cuenta llegue; no pude impedirlo.
La cuenta se abrió. Que la contraseña compartida cambie hoy mismo, por favor.
Cambió. Ahora cada uno tiene su cuenta.

No puedo entrar desde el lunes
{sys} no acepta mi contraseña desde el lunes. Algo envía una contraseña vieja cada diez minutos
y mi cuenta se bloquea.
Debe ser un script. ¿Habías escrito tu contraseña en algún trabajo?
Sí, el año pasado, en una máquina en {town}. {who} sabe cuál es.
Desbloqueé la cuenta y detuve el trabajo. Esta semana le daré a él una clave aparte.
Ya puedo entrar, gracias. Esta vez no escribí mi contraseña en ningún sitio.
`),
  payments: list(`
Lista de pagos en espera
La lista de pagos de {town} está otra vez en espera. Los importes son correctos, pero quien daba
la segunda aprobación dejó la empresa en otoño.
{who} puede aprobar en su lugar. Pedí el cambio en {sys}.
Gracias. La autorización llegó, pero con el límite antiguo; dos pagos grandes siguen en espera.
Subí el límite solo por hoy. ¿Miras mañana si volvió a la normalidad?
Salieron los dos, y el límite también está normal otra vez.

La conciliación no cuadra con el banco
La conciliación de {town} descuadra como el mes pasado. {sys} cuenta una factura dos veces.
¿Sabes cuál es? Era un archivo que llegó en dos partes el mes pasado.
La encontré; {who} ayudó. El archivo se reenvió tras el plazo y nada lo comprueba.
Por ahora asiento la diferencia a mano. Hace falta una comprobación por nombre de archivo.
La comprobación está activa desde ayer. El mes que viene no hará falta asiento manual.
`),
  wallet: list(`
La cartera no ha recibido nada
La cartera de {town} no ha recibido nada desde el viernes. La dirección coincide con la del mes pasado.
¿Coincide también en {sys}? A veces alguien cambia un carácter.
Coincide en ambos. {who} lo confirmó con el banco esta mañana.
Entonces aún no ha pagado nadie. La dejo en observación hasta mañana.
Si mañana no entra nada, aviso a {who} para que llame al cliente.

Clave de firma antigua
La clave de firma que usa {town} es la anterior. La nueva está guardada en {sys}, pero nadie la
ha publicado.
¿Quién puede publicarla? {who} tiene el permiso, pero está de vacaciones hasta el jueves.
Puedo darle el permiso a {who} hoy, y tú la publicas mañana por la mañana.
Hecho. La clave nueva lleva en el aire desde las nueve.
`),
  people: list(`
Compañera nueva sin acceso
La compañera nueva en {town} espera el acceso a {sys} desde el martes. El formulario está
aprobado, pero nadie se ha hecho cargo.
En mi lista no aparece el formulario. ¿Cuál rellenaste?
El de la página de personal. {who} lo firmó el lunes.
Ese formulario antiguo no va a ningún sitio. Abrí la cuenta sin él; envías el correcto después.
La compañera ya entró. El formulario correcto va en camino.

Lista de accesos para la auditoría
Los auditores quieren la lista de quien tiene escritura en {sys}. La de la carpeta es del año pasado.
Por la tarde saco una nueva. ¿Quieren también las cuentas de servicio?
Sí, todas. En la lista vieja, {who} vio que once personas de {town} no deberían estar.
Nueve ya se borraron. Las dos restantes necesitan la aprobación de sus responsables.
Tengo las dos aprobaciones por escrito. Si la extraes, la envío.
`),
  systems: list(`
La copia fue a la máquina equivocada
La prueba de restauración de la base de datos {sys} fue a una máquina en {town} a la que los
socios pueden llegar.
¿Quién ejecutó el trabajo? {who} tenía la ventana de las once a las tres.
Fue {who}, con el perfil antiguo. Ya le avisé de que no lo use más.
¿La copia ya se borró de allí? Es la que tiene las nóminas.
Borrada a las ocho. El número del caso está en el expediente si quieres comprobarlo.

El certificado está a punto de vencer
El certificado de {sys} caduca en nueve días y el aviso va a un buzón que nadie lee.
He pedido uno nuevo. ¿Quién puede instalarlo en el servidor de {town}?
{who} puede, pero no antes del miércoles.
El miércoles está a tiempo. El archivo está en el sitio de siempre.
Instalado, y {sys} ya muestra el nuevo. Desde ahora el aviso irá a todo el equipo.
`),
  ordinary: list(`
Reunión del lunes aplazada
La reunión del lunes en {town} pasa al martes, a las diez. La sala de {sys} estaba ocupada.
¿Quién avisó al grupo? {who} envió la invitación nueva hace un momento.
Yo la vi. Llevo el orden del día de la semana pasada.
Entonces cerrado. Nos vemos allí.

Aparcamiento cerrado por las obras
El aparcamiento de {town} estará dos semanas cerrado por las obras. La lista de plazas libres la
tiene {who}, que las reparte.
¿Hay plaza para visita? Espero a dos personas el martes.
Solo en la calle detrás del edificio. ¿Quieres que reserve una de las nuestras?
Una basta; vienen juntos. Gracias.
La número 14 es tuya. Y las obras se alargaron una semana.
`),
};

// A sentence that fits every affair, as in letters.js.
const more = (pick, ...key) => {
  const p = (l, k) => pick(l, ...key, k);
  return p([
    () => `Hablé con {who} de esto ${p(['ayer', 'esta mañana', 'por teléfono', 'la semana pasada', 'en el pasillo'], 1)}.`, () => `El caso es OPS-{ticket}${p(['', ', por si lo necesitas', '. Escribe tu respuesta también allí', '. {who} lo lleva'], 1)}.`,
    () => `Estoy ${p(['ausente', 'en {town}', 'en formación', 'en el turno de noche'], 1)} desde el ${p(['martes', 'miércoles', 'jueves'], 2)}, así que ${p(['escribe', 'llama antes si puedes', '{who} puede ayudarte entonces'], 3)}.`, () => `Si ${p(['algo no queda claro', 'es más fácil', 'necesitas más'], 1)}, ${p(['llámame', 'puedo pasarme', 'hablamos al mediodía', 'escribe a {who}'], 2)}.`,
    () => p(['Siento la respuesta tardía.', 'Escribo breve, estoy entre dos reuniones.', '{who} está en copia, para que sepa.', 'Espero que tu semana vaya bien.', 'Saludos de {who} también.'], 1),
  ], 0)();
};

export const SPANISH = {
  locale: 'es', land: 'ES', AFFAIRS, more, reply: 'Re: ', word: 'factura',
  hi: ['Hola,', 'Hola {first},', 'Buenos días,', '{first},', 'Hola,', 'Estimado {first},', 'Querido {first},'], bye: ['Saludos,', 'Gracias,', 'Un saludo,', 'Gracias por todo,', 'Hasta pronto,', 'Atentamente,'],
  lead: ['Puedes verlo tú mismo: {url} , clave {token} .', 'Uso {token} en {url} para esto, solo lectura.', 'Los datos están en {host} . Usa esto hasta que funcione el tuyo: {token} .', 'Para comprobar: {url} con {token} . Por favor, no lo compartas.', 'Todo está en {url} . Mi acceso es {token} , basta para mirar.'],
  nolead: ['Más en mi mensaje del {back}.', 'Los detalles están en lo que envié el {back}.', 'Mira también mi correo del {back}, de antes del cambio.', '', '', '', ''],
  towns: ['Madrid', 'Barcelona', 'Valencia', 'Sevilla', 'Zaragoza', 'Málaga', 'Bilbao', 'Alicante', 'Córdoba', 'Valladolid', 'Vigo', 'Granada'],
  first: words(`María José Carmen Ana Laura Lucía Sofía Marta Cristina Andrea Paula Isabel Elena Beatriz
    Javier Manuel Antonio José Francisco David Daniel Pablo Alejandro Miguel Ángel Carlos Fernando Luis Jorge Rafael Pedro Ramón Sergio Álvaro Alberto Rubén`),
  last: words(`García Rodríguez González Fernández López Martínez Sánchez Pérez Martín Gómez Ruiz Hernández Jiménez Díaz Moreno Álvarez Muñoz Romero Alonso Gutiérrez Navarro Torres Domínguez Vázquez Ramos Gil Serrano Blanco Suárez Molina Morales`),
};
