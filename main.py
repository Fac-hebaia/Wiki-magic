from fastapi import FastAPI, HTTPException, Depends
from fastapi.security import OAuth2PasswordBearer, OAuth2PasswordRequestForm
from sqlmodel import SQLModel, Field, create_engine, Session, select
from typing import Optional
from pydantic import EmailStr, BaseModel
from passlib.context import CryptContext
from jose import jwt, JWTError
from datetime import datetime, timedelta, timezone
from fastapi.middleware.cors import CORSMiddleware
import httpx

api = FastAPI()

api = FastAPI()

api.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)


class Usuario(SQLModel, table=True):
    id: Optional[int] = Field(default=None, primary_key=True)
    username: str = Field(unique=True, index=True)
    email: EmailStr = Field(unique=True, index=True)
    hash_password: str


class Mazo(SQLModel, table=True):
    id: Optional[int] = Field(default=None, primary_key=True)
    nombre: str = Field(min_length=1, max_length=100)
    descripcion: Optional[str] = None
    formato: str = Field(default="commander")  # commander, legacy, etc.
    comandante: str  # nombre de la carta comandante
    usuario_id: int = Field(foreign_key="usuario.id")
    fecha_creacion: datetime = Field(default_factory=datetime.now)

class CartaEnMazo(SQLModel, table=True):
    id: Optional[int] = Field(default=None, primary_key=True)
    mazo_id: int = Field(foreign_key="mazo.id")
    carta_id: str  # ID de Scryfall
    nombre_carta: str
    cantidad: int = Field(default=1)


class Post(SQLModel, table=True):
    id: Optional[int] = Field(default=None, primary_key=True)
    titulo: str = Field(min_length=1, max_length=200)
    contenido: str
    usuario_id: int = Field(foreign_key="usuario.id")
    fecha_creacion: datetime = Field(default_factory=datetime.now)

class Comentario(SQLModel, table=True):
    id: Optional[int] = Field(default=None, primary_key=True)
    contenido: str
    usuario_id: int = Field(foreign_key="usuario.id")
    post_id: int = Field(foreign_key="post.id")
    fecha_creacion: datetime = Field(default_factory=datetime.now)


class Voto(SQLModel, table=True):
    id: Optional[int] = Field(default=None, primary_key=True)
    carta_id: str  # ID de Scryfall
    nombre_carta: str
    usuario_id: int = Field(foreign_key="usuario.id")


# modelos para validar los datos

class UsuarioRegistro(BaseModel):
    username: str
    email: EmailStr
    password: str

class UsuarioLogin(BaseModel):
    username: str
    password: str

class MazoCrear(BaseModel):
    nombre: str
    descripcion: Optional[str] = None
    formato: str = "commander"
    comandante: str

class MazoActualizar(BaseModel):
    nombre: str
    descripcion: Optional[str] = None
    comandante: str

class CartaAgregar(BaseModel):
    carta_id: int       # ID de Scryfall
    nombre_carta: str
    cantidad: int = 1

class PostCrear(BaseModel):
    titulo: str
    contenido: str

class ComentarioCrear(BaseModel):
    contenido: str

class VotoCrear(BaseModel):
    carta_id: str
    nombre_carta: str

# base de datos

database="sqlite:///base_de_datos.db"
engine=create_engine(database, echo=True)

def crear_base_de_datos():
    SQLModel.metadata.create_all(engine)

@api.on_event("startup")
def startup_event():
    crear_base_de_datos()



# configuracion de los tokens
SECRET_KEY = "supersecretkey"
ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = 30

pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")
oauth2_scheme = OAuth2PasswordBearer(tokenUrl="login")

def hasear_contraseña(password: str) -> str:
    return pwd_context.hash(password)

def verificar_contraseña(plain_password: str, hashed_password: str) -> bool:
    return pwd_context.verify(plain_password, hashed_password)

def crear_token(data: dict) -> str:
    to_encode = data.copy()
    expire=datetime.now(timezone.utc) + timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES)
    to_encode.update({"exp": expire})
    encoded_jwt = jwt.encode(to_encode, SECRET_KEY, algorithm=ALGORITHM)
    return encoded_jwt

def verificar_token(token: str):
    try:
        payload= jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        username = payload.get("sub")
        if username is None:
            return None
        return username
    except JWTError:
        return {"error": "Token inválido o expirado"}
    
def obtener_usuario(token: str = Depends(oauth2_scheme)):
    username = verificar_token(token)
    if username is None:
        raise HTTPException(status_code=401, detail="Token inválido o expirado")
    with Session(engine) as session:
        usuario = session.exec(select(Usuario).where(Usuario.username == username)).first()
        if usuario is None:
            raise HTTPException(status_code=404, detail="Usuario no encontrado")
        return usuario
    
@api.post("/registro", tags=["Usuarios"])
def registrar_usuario(usuario: UsuarioRegistro):
    with Session(engine) as session:
        user_registred = session.exec(select(Usuario).where(Usuario.username == usuario.username and Usuario.email == usuario.email)).first()
        if user_registred:
            raise HTTPException(status_code=400, detail="El nombre de usuario o email ya están registrados")
        nuevo_usuario = Usuario(username=usuario.username, email=usuario.email, hash_password=hasear_contraseña(usuario.password))
        session.add(nuevo_usuario)
        session.commit()
        session.refresh(nuevo_usuario)
        return {"message": "Usuario registrado exitosamente"}

@api.post("/login", tags=["Usuarios"])
def Login(form_data: OAuth2PasswordRequestForm = Depends()):
    with Session(engine) as session:
        usuario = session.exec(select(Usuario).where(Usuario.username == form_data.username)).first()
        if not usuario or not verificar_contraseña(form_data.password, usuario.hash_password):
            raise HTTPException(status_code=400, detail="Nombre de usuario o contraseña incorrectos")
        token=crear_token({"sub": usuario.username})
        return {"access_token": token, "token_type": "bearer"}

@api.post("/mazos", tags=["Mazos"])
def crear_mazo(mazo: MazoCrear, usuario_actual: Usuario = Depends(obtener_usuario)):
    with Session(engine) as session:
        nuevo_mazo = Mazo(nombre=mazo.nombre, descripcion=mazo.descripcion, formato=mazo.formato, comandante=mazo.comandante, usuario_id=usuario_actual.id)
        session.add(nuevo_mazo)
        session.commit()
        session.refresh(nuevo_mazo)
        return {"message": "Mazo creado exitosamente", "Mazo": nuevo_mazo.nombre}
    
@api.get("/mazos", tags=["Mazos"])
def ver_mazos(usuario_actual: Usuario = Depends(obtener_usuario)):
    with Session(engine) as session:
        mazos = session.exec(select(Mazo).where(Mazo.usuario_id == usuario_actual.id)).all()
        return mazos

@api.delete("/mazos/{mazo_id}", tags=["Mazos"])
def eliminar_mazo(mazo_id: int, usuario_actual: Usuario = Depends(obtener_usuario)):
    with Session(engine) as session:
        mazo = session.exec(select(Mazo).where(Mazo.id == mazo_id , Mazo.usuario_id == usuario_actual.id)).first()
        if not mazo:
            raise HTTPException(status_code=404, detail="Mazo no encontrado")
        session.delete(mazo)
        session.commit()
        return {"message": "Mazo eliminado exitosamente"}
    
@api.post("/mazos/{mazo_id}/cartas", tags=["Mazos"])
def agregar_carta(mazo_id: int, carta: CartaAgregar, usuario_actual: Usuario = Depends(obtener_usuario)):
    with Session(engine) as session:
        mazo = session.exec(select(Mazo).where(Mazo.id == mazo_id , Mazo.usuario_id == usuario_actual.id)).first()
        if not mazo:
            raise HTTPException(status_code=404, detail="Mazo no encontrado")
        carta_en_mazo = session.exec(select(CartaEnMazo).where(CartaEnMazo.mazo_id == mazo_id , CartaEnMazo.carta_id == carta.carta_id)).first()
        if carta_en_mazo:
            carta_en_mazo.cantidad += carta.cantidad
            session.add(carta_en_mazo)
        else:
            nueva_carta = CartaEnMazo(mazo_id=mazo_id, carta_id=carta.carta_id, cantidad=carta.cantidad, nombre_carta=carta.nombre_carta)
            session.add(nueva_carta)
        session.commit()
        return {"message": "Carta agregada al mazo exitosamente"}

@api.get("/mazos/{mazo_id}/cartas", tags=["Mazos"])
def ver_cartas_en_mazo(mazo_id: int, usuario_actual: Usuario= Depends(obtener_usuario)):
    with Session(engine) as session:
        mazo = session.exec(select(Mazo).where(Mazo.id == mazo_id , Mazo.usuario_id == usuario_actual.id)).first()
        if not mazo:
            raise HTTPException(status_code=404, detail="Mazo no encontrado")
        cartas = session.exec(select(CartaEnMazo).where(CartaEnMazo.mazo_id == mazo_id)).all()
        return cartas
    
@api.post("/posts", tags=["Foro"])
def crear_post(post: PostCrear, usuario_actual: Usuario = Depends(obtener_usuario)):
    with Session(engine) as session:
        nuevo_post = Post(titulo=post.titulo, contenido=post.contenido, usuario_id=usuario_actual.id)
        session.add(nuevo_post)
        session.commit()
        session.refresh(nuevo_post)
        return {"message": "Post creado exitosamente", "Post": nuevo_post.titulo}

@api.get("/posts", tags=["Foro"])
def ver_posts():
    with Session(engine) as session:
        posts = session.exec(select(Post)).all()
        return posts
    
@api.get("/posts/{post_id}", tags=["Foro"])
def ver_post(post_id: int):
    with Session(engine) as session:
        post = session.get(Post, post_id)
        if post is None:
            raise HTTPException(status_code=404, detail="Post no encontrado")
        return post
    
@api.delete("/posts/{post_id}", tags=["Foro"])
def eliminar_post(post_id: int, usuario_actual: Usuario = Depends(obtener_usuario)):
    with Session(engine) as session:
        post = session.get(Post, post_id)
        if post is None:
            raise HTTPException(status_code=404, detail="Post no encontrado")
        if post.usuario_id != usuario_actual.id:
            raise HTTPException(status_code=403, detail="No tienes permiso para eliminar este post")
        session.delete(post)
        session.commit()
        return {"message": "Post eliminado exitosamente"}

@api.post("/posts/{post_id}/comentarios", tags=["Foro"])
def crear_comentario(post_id: int, comentario: ComentarioCrear, usuario_actual: Usuario = Depends(obtener_usuario)):
    with Session(engine) as session:
        post = session.get(Post, post_id)
        if post is None:
            raise HTTPException(status_code=404, detail="Post no encontrado")
        nuevo_comentario = Comentario(contenido=comentario.contenido, usuario_id=usuario_actual.id, post_id=post_id)
        session.add(nuevo_comentario)
        session.commit()
        session.refresh(nuevo_comentario)
        return nuevo_comentario
    


@api.get("/posts/{post_id}/comentarios", tags=["Foro"])
def ver_comentarios(post_id: int):
    with Session(engine) as session:
        comentarios = session.exec(select(Comentario).where(Comentario.post_id == post_id)).all()
        return comentarios

@api.post("/votos", tags=["Votos"])
def votar_carta(voto: VotoCrear, usuario_actual: Usuario = Depends(obtener_usuario)):
    with Session(engine) as session:
        voto_existente = session.exec(select(Voto).where(Voto.usuario_id == usuario_actual.id and Voto.carta_id == voto.carta_id)).first()
        if voto_existente:
            raise HTTPException(status_code=400, detail="Ya has votado por esta carta")    
        nuevo_voto = Voto(usuario_id=usuario_actual.id, carta_id=voto.carta_id)
        session.add(nuevo_voto)
        session.commit()
        return {"message": "Voto registrado exitosamente"}

@api.get("/ranking", tags=["Votos"])
def ver_ranking():
    with Session(engine) as session:
        votos = session.exec(select(Voto)).all()
        conteo = {}
        for voto in votos:
            if voto.carta_id not in conteo:
                conteo[voto.carta_id] = {"carta_id": voto.carta_id, "nombre": voto.nombre_carta, "votos": 0}
            conteo[voto.carta_id]["votos"] += 1
        # Ordenar por votos de mayor a menor
        ranking = sorted(conteo.values(), key=lambda x: x["votos"], reverse=True)
        return ranking[:20]
    
@api.get("/cartas/buscar", tags=["Cartas"])
async def buscar_carta(nombre: str):
    async with httpx.AsyncClient() as client:
        respuesta = await client.get(f"https://api.scryfall.com/cards/search?q=name:{nombre}&order=name")
        if respuesta.status_code == 404 or respuesta.status_code == 422:
            raise HTTPException(status_code=404, detail="No se encontraron cartas")
        data = respuesta.json()
        cartas = []
        for carta in data["data"][:10]:
            if "image_uris" in carta:
                imagen = carta["image_uris"].get("normal", "")
            elif "card_faces" in carta:
                imagen = carta["card_faces"][0].get("image_uris", {}).get("normal", "")
            else:
                imagen = ""
            cartas.append({
    "id": carta["id"],
    "nombre": carta["name"],
    "tipo": carta.get("type_line", ""),
    "texto": carta.get("oracle_text") or carta.get("card_faces", [{}])[0].get("oracle_text", ""),
    "imagen": imagen,
    "mana": carta.get("mana_cost") or carta.get("card_faces", [{}])[0].get("mana_cost", ""),
    "precio_usd": carta.get("prices", {}).get("usd", "N/A"),
    "precio_ck": carta.get("prices", {}).get("ck", "N/A"),
})
        return cartas
        