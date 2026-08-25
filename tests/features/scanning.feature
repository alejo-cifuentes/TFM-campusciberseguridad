# language: es
Característica: Escaneo y Enumeración de Red Local

  Como auditor de ciberseguridad ofensiva
  Quiero realizar un escaneo y enumeración en la red local
  Para identificar los hosts activos, puertos abiertos y sistemas operativos

  Escenario: Escaneo básico de un host de prueba local
    Dado que el motor de escaneo está inicializado en modo simulación
    Cuando el usuario solicita escanear el rango "127.0.0.1" en el puerto "80"
    Entonces el reporte de escaneo debe contener al menos "1" hosts descubiertos
    Y el host "127.0.0.1" debe tener el puerto "80" en estado "open"
