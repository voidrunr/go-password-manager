port module Main exposing (main)

import Browser
import Dict exposing (Dict)
import Html exposing (Html, button, div, h1, h2, input, label, li, option, p, select, span, text, textarea, ul)
import Html.Attributes as A
import Html.Events exposing (onClick, onInput)
import Http
import Json.Decode as D
import Json.Encode as E
import Set exposing (Set)


-- PORTS


port cryptoRequest : { id : Int, op : String, payload : String } -> Cmd msg


port cryptoResponse : (CryptoResult -> msg) -> Sub msg


port fileRead : (FileResult -> msg) -> Sub msg


port downloadFile : { name : String, base64 : String } -> Cmd msg


port storeSession : { clientId : String, login : String } -> Cmd msg


type alias CryptoResult =
    { id : Int, ok : Bool, result : String, error : String }


type alias FileResult =
    { name : String, base64 : String, error : String }


-- TYPES


type Screen
    = AuthScreen
    | VaultScreen


type AuthMode
    = LoginMode
    | RegisterMode


type alias Flags =
    { login : String, clientId : String }


type alias Payload =
    { kind : String
    , title : String
    , metadata : String
    , login : String
    , password : String
    , text : String
    , binary : String
    , card : Maybe Card
    , otp : Maybe Otp
    }


type alias Card =
    { number : String, holder : String, expiry : String, cvv : String, bankName : String }


type alias Otp =
    { secret : String, algorithm : String, digits : Int, period : Int, counter : Int }


type alias Entry =
    { id : String
    , payload : Payload
    , updatedAt : String
    , ciphertext : String
    , nonce : String
    , clientUpdatedUnixMs : Int
    , deleted : Bool
    }


type alias Secret =
    { id : String
    , ciphertext : String
    , nonce : String
    , clientUpdatedUnixMs : Int
    , clientId : String
    , deleted : Bool
    }


type alias Form =
    { id : Maybe String
    , kind : String
    , title : String
    , metadata : String
    , login : String
    , password : String
    , text : String
    , binary : String
    , binaryName : String
    , cardNumber : String
    , cardHolder : String
    , cardExpiry : String
    , cardCvv : String
    , cardBank : String
    , otpSecret : String
    , otpAlgorithm : String
    , otpDigits : String
    , otpPeriod : String
    , otpCounter : String
    }


type alias OtpCode =
    { entryId : String, code : String }


type Pending
    = PRegister
    | PDeriveVerifier
    | PUnwrap
    | PClientId
    | PNowSave (Maybe String) Payload
    | PNewIdSave Payload String
    | PEncryptSave String (Maybe Payload) String Bool
    | PNowDelete String
    | PDecryptConflict Secret
    | PDecryptPull Secret
    | POtp String


type alias Model =
    { screen : Screen
    , authMode : AuthMode
    , loginInput : String
    , passwordInput : String
    , confirmInput : String
    , busy : Bool
    , error : String
    , notice : String
    , login : String
    , password : String
    , accessToken : String
    , refreshToken : String
    , passwordHash : String
    , dataKey : String
    , clientId : String
    , cursor : Int
    , entries : Dict String Entry
    , dirty : Set String
    , selected : Maybe String
    , editing : Maybe Form
    , filter : String
    , otpCode : Maybe OtpCode
    , pending : Dict Int Pending
    , nextId : Int
    , conflicts : List Secret
    , pullItems : List Secret
    , pullSince : Int
    , pullCursor : Int
    , pullCount : Int
    , pushedIds : List String
    , syncing : Bool
    }


emptyModel : Model
emptyModel =
    { screen = AuthScreen
    , authMode = LoginMode
    , loginInput = ""
    , passwordInput = ""
    , confirmInput = ""
    , busy = False
    , error = ""
    , notice = ""
    , login = ""
    , password = ""
    , accessToken = ""
    , refreshToken = ""
    , passwordHash = ""
    , dataKey = ""
    , clientId = ""
    , cursor = 0
    , entries = Dict.empty
    , dirty = Set.empty
    , selected = Nothing
    , editing = Nothing
    , filter = ""
    , otpCode = Nothing
    , pending = Dict.empty
    , nextId = 1
    , conflicts = []
    , pullItems = []
    , pullSince = 0
    , pullCursor = 0
    , pullCount = 0
    , pushedIds = []
    , syncing = False
    }


emptyPayload : Payload
emptyPayload =
    { kind = "credential"
    , title = ""
    , metadata = ""
    , login = ""
    , password = ""
    , text = ""
    , binary = ""
    , card = Nothing
    , otp = Nothing
    }


-- MAIN


main : Program Flags Model Msg
main =
    Browser.element
        { init = init
        , update = update
        , view = view
        , subscriptions = subscriptions
        }


init : Flags -> ( Model, Cmd Msg )
init flags =
    ( { emptyModel | loginInput = flags.login, clientId = flags.clientId }, Cmd.none )


subscriptions : Model -> Sub Msg
subscriptions _ =
    Sub.batch
        [ cryptoResponse CryptoResponse
        , fileRead FileRead
        ]


-- MESSAGES


type Msg
    = NoOp
    | UpdateLogin String
    | UpdatePassword String
    | UpdateConfirm String
    | SetAuthMode AuthMode
    | SubmitAuth
    | Logout
    | Sync
    | UpdateFilter String
    | SelectEntry String
    | StartAdd
    | StartEdit
    | CancelEdit
    | DeleteEntry
    | SetKind String
    | UpdateField String String
    | SubmitForm
    | FileRead FileResult
    | GenerateOtp String
    | DownloadBinary
    | CryptoResponse CryptoResult
    | GotRegister (Result Http.Error TokenPair)
    | GotHint (Result Http.Error Hint)
    | GotLogin (Result Http.Error LoginResult)
    | GotRefresh (Result Http.Error TokenPair)
    | GotPush (Result Http.Error PushResult)
    | GotPull (Result Http.Error PullResult)


-- RESPONSE TYPES


type alias TokenPair =
    { accessToken : String, refreshToken : String }


type alias Hint =
    { salt : String, memory : Int, time : Int, threads : Int }


type alias LoginResult =
    { pair : TokenPair
    , passwordHash : String
    , kdfSalt : String
    , wrappedKey : String
    , wrapNonce : String
    }


type alias PushResult =
    { conflicts : List Secret, cursor : Int }


type alias PullResult =
    { items : List Secret, cursor : Int }


-- DECODERS


str : String -> D.Decoder String
str name =
    D.oneOf [ D.field name D.string, D.succeed "" ]


intOr : String -> Int -> D.Decoder Int
intOr name fallback =
    D.oneOf [ D.field name D.int, D.succeed fallback ]


type alias PayloadBase =
    { kind : String
    , title : String
    , metadata : String
    , login : String
    , password : String
    , text : String
    , binary : String
    }


basePayloadDecoder : D.Decoder PayloadBase
basePayloadDecoder =
    D.map7 PayloadBase
        (D.oneOf [ D.field "kind" D.string, D.succeed "credential" ])
        (str "title")
        (str "metadata")
        (str "login")
        (str "password")
        (str "text")
        (str "binary")


specificsDecoder : D.Decoder { card : Maybe Card, otp : Maybe Otp }
specificsDecoder =
    D.map2 (\card otp -> { card = card, otp = otp })
        (D.oneOf [ D.field "card" (D.nullable cardDecoder), D.succeed Nothing ])
        (D.oneOf [ D.field "otp" (D.nullable otpDecoder), D.succeed Nothing ])


payloadDecoder : D.Decoder Payload
payloadDecoder =
    D.map2
        (\base specific ->
            { kind = base.kind
            , title = base.title
            , metadata = base.metadata
            , login = base.login
            , password = base.password
            , text = base.text
            , binary = base.binary
            , card = specific.card
            , otp = specific.otp
            }
        )
        basePayloadDecoder
        specificsDecoder


cardDecoder : D.Decoder Card
cardDecoder =
    D.map5 Card
        (str "number")
        (str "holder")
        (str "expiry")
        (str "cvv")
        (str "bank_name")


otpDecoder : D.Decoder Otp
otpDecoder =
    D.map5 Otp
        (str "secret")
        (str "algorithm")
        (intOr "digits" 6)
        (intOr "period" 0)
        (intOr "counter" 0)


secretDecoder : D.Decoder Secret
secretDecoder =
    D.map6 Secret
        (D.field "id" D.string)
        (D.field "ciphertext" D.string)
        (D.field "nonce" D.string)
        (D.field "client_updated_unix_ms" D.int)
        (D.field "client_id" D.string)
        (D.field "deleted" D.bool)


tokenPairDecoder : D.Decoder TokenPair
tokenPairDecoder =
    D.map2 TokenPair
        (D.field "access_token" D.string)
        (D.field "refresh_token" D.string)


hintDecoder : D.Decoder Hint
hintDecoder =
    D.map4 Hint
        (D.field "salt" D.string)
        (D.field "memory" D.int)
        (D.field "time" D.int)
        (D.field "threads" D.int)


loginResultDecoder : D.Decoder LoginResult
loginResultDecoder =
    D.map5 LoginResult
        tokenPairDecoder
        (D.field "password_hash" D.string)
        (D.field "kdf_salt" D.string)
        (D.field "wrapped_key" D.string)
        (D.field "wrap_nonce" D.string)


pushResultDecoder : D.Decoder PushResult
pushResultDecoder =
    D.map2 PushResult
        (D.field "conflicts" (D.list secretDecoder))
        (D.field "cursor" D.int)


pullResultDecoder : D.Decoder PullResult
pullResultDecoder =
    D.map2 PullResult
        (D.field "items" (D.list secretDecoder))
        (D.field "cursor" D.int)


-- ENCODERS


payloadEncoder : Payload -> E.Value
payloadEncoder p =
    E.object <|
        [ ( "kind", E.string p.kind )
        , ( "title", E.string p.title )
        ]
            ++ optionalString "metadata" p.metadata
            ++ optionalString "login" p.login
            ++ optionalString "password" p.password
            ++ optionalString "text" p.text
            ++ optionalString "binary" p.binary
            ++ (case p.card of
                    Just card ->
                        [ ( "card", cardEncoder card ) ]

                    Nothing ->
                        []
               )
            ++ (case p.otp of
                    Just otp ->
                        [ ( "otp", otpEncoder otp ) ]

                    Nothing ->
                        []
               )


optionalString : String -> String -> List ( String, E.Value )
optionalString key value =
    if String.isEmpty value then
        []

    else
        [ ( key, E.string value ) ]


cardEncoder : Card -> E.Value
cardEncoder card =
    E.object <|
        [ ( "number", E.string card.number )
        , ( "holder", E.string card.holder )
        , ( "expiry", E.string card.expiry )
        , ( "cvv", E.string card.cvv )
        ]
            ++ optionalString "bank_name" card.bankName


otpEncoder : Otp -> E.Value
otpEncoder otp =
    E.object
        ([ ( "secret", E.string otp.secret )
         , ( "algorithm", E.string otp.algorithm )
         , ( "digits", E.int otp.digits )
         ]
            ++ (if otp.period > 0 then
                    [ ( "period", E.int otp.period ) ]

                else
                    []
               )
            ++ (if otp.counter > 0 then
                    [ ( "counter", E.int otp.counter ) ]

                else
                    []
               )
        )


secretEncoder : String -> Entry -> E.Value
secretEncoder clientId entry =
    E.object
        [ ( "id", E.string entry.id )
        , ( "ciphertext", E.string entry.ciphertext )
        , ( "nonce", E.string entry.nonce )
        , ( "client_updated_unix_ms", E.int entry.clientUpdatedUnixMs )
        , ( "client_id", E.string clientId )
        , ( "deleted", E.bool entry.deleted )
        ]


encryptBody : Model -> String -> Maybe Payload -> String -> Bool -> E.Value
encryptBody model id maybePayload updatedAt deleted =
    E.object
        [ ( "dataKey", E.string model.dataKey )
        , ( "login", E.string model.login )
        , ( "id", E.string id )
        , ( "payload", Maybe.withDefault E.null (Maybe.map payloadEncoder maybePayload) )
        , ( "updatedAt", E.string updatedAt )
        , ( "deleted", E.bool deleted )
        ]


decryptBody : Model -> Secret -> E.Value
decryptBody model secret =
    E.object
        [ ( "dataKey", E.string model.dataKey )
        , ( "login", E.string model.login )
        , ( "id", E.string secret.id )
        , ( "ciphertext", E.string secret.ciphertext )
        , ( "nonce", E.string secret.nonce )
        , ( "clientUpdatedUnixMs", E.int secret.clientUpdatedUnixMs )
        ]


-- UPDATE


update : Msg -> Model -> ( Model, Cmd Msg )
update msg model =
    case msg of
        NoOp ->
            ( model, Cmd.none )

        UpdateLogin value ->
            ( { model | loginInput = value }, Cmd.none )

        UpdatePassword value ->
            ( { model | passwordInput = value }, Cmd.none )

        UpdateConfirm value ->
            ( { model | confirmInput = value }, Cmd.none )

        SetAuthMode mode ->
            ( { model | authMode = mode, error = "" }, Cmd.none )

        SubmitAuth ->
            submitAuth model

        Logout ->
            let
                cmd =
                    if String.isEmpty model.refreshToken then
                        Cmd.none

                    else
                        Http.post
                            { url = "/api/v1/auth/logout"
                            , body = Http.jsonBody (E.object [ ( "refresh_token", E.string model.refreshToken ) ])
                            , expect = Http.expectString (\_ -> NoOp)
                            }
            in
            ( { emptyModel | loginInput = model.loginInput, clientId = model.clientId }, cmd )

        Sync ->
            if model.busy || model.syncing then
                ( model, Cmd.none )

            else
                startSync { model | notice = "", error = "" }

        UpdateFilter value ->
            ( { model | filter = value }, Cmd.none )

        SelectEntry id ->
            ( { model | selected = Just id, otpCode = Nothing, editing = Nothing }, Cmd.none )

        StartAdd ->
            ( { model | editing = Just (defaultForm "credential"), selected = Nothing, error = "" }, Cmd.none )

        StartEdit ->
            case selectedEntry model of
                Just entry ->
                    ( { model | editing = Just (formFromEntry entry), error = "" }, Cmd.none )

                Nothing ->
                    ( model, Cmd.none )

        CancelEdit ->
            ( { model | editing = Nothing }, Cmd.none )

        DeleteEntry ->
            case model.selected of
                Just id ->
                    sendCrypto { model | error = "" } (PNowDelete id) "now" (E.object [])

                Nothing ->
                    ( model, Cmd.none )

        SetKind kind ->
            updateFormField "kind" kind model

        UpdateField key value ->
            updateFormField key value model

        SubmitForm ->
            submitForm model

        FileRead result ->
            applyFileRead result model

        GenerateOtp id ->
            generateOtp id model

        DownloadBinary ->
            case selectedEntry model of
                Just entry ->
                    if String.isEmpty entry.payload.binary then
                        ( model, Cmd.none )

                    else
                        ( model
                        , downloadFile
                            { name =
                                if String.isEmpty entry.payload.metadata then
                                    "secret.bin"

                                else
                                    entry.payload.metadata
                            , base64 = entry.payload.binary
                            }
                        )

                Nothing ->
                    ( model, Cmd.none )

        CryptoResponse result ->
            case Dict.get result.id model.pending of
                Nothing ->
                    ( model, Cmd.none )

                Just pending ->
                    let
                        cleared =
                            { model | pending = Dict.remove result.id model.pending }
                    in
                    if result.ok then
                        handleCrypto cleared pending result.result

                    else
                        ( { cleared | busy = False, syncing = False, error = nonEmpty result.error "Crypto operation failed" }, Cmd.none )

        GotRegister (Ok pair) ->
            let
                withTokens =
                    { model | accessToken = pair.accessToken, refreshToken = pair.refreshToken, screen = VaultScreen, passwordInput = "", password = "", confirmInput = "" }

                ( synced, syncCmd ) =
                    startSync withTokens
            in
            ( synced
            , Cmd.batch
                [ storeSession { clientId = synced.clientId, login = synced.login }
                , syncCmd
                ]
            )

        GotRegister (Err err) ->
            authError model err

        GotHint (Ok hint) ->
            sendCrypto model
                PDeriveVerifier
                "deriveVerifier"
                (E.object
                    [ ( "password", E.string model.password )
                    , ( "salt", E.string hint.salt )
                    , ( "memory", E.int hint.memory )
                    , ( "time", E.int hint.time )
                    , ( "threads", E.int hint.threads )
                    ]
                )

        GotHint (Err err) ->
            authError model err

        GotLogin (Ok result) ->
            sendCrypto
                { model
                    | accessToken = result.pair.accessToken
                    , refreshToken = result.pair.refreshToken
                    , passwordHash = result.passwordHash
                }
                PUnwrap
                "unwrapDataKey"
                (E.object
                    [ ( "password", E.string model.password )
                    , ( "kdfSalt", E.string result.kdfSalt )
                    , ( "wrappedKey", E.string result.wrappedKey )
                    , ( "wrapNonce", E.string result.wrapNonce )
                    ]
                )

        GotLogin (Err err) ->
            authError model err

        GotRefresh (Ok pair) ->
            startSync { model | accessToken = pair.accessToken, refreshToken = pair.refreshToken }

        GotRefresh (Err _) ->
            toAuth model "Session expired, please log in again"

        GotPush (Ok result) ->
            let
                cleared =
                    { model
                        | dirty = Set.diff model.dirty (Set.fromList model.pushedIds)
                        , cursor = max model.cursor result.cursor
                        , conflicts = result.conflicts
                    }
            in
            processNextConflict cleared

        GotPush (Err err) ->
            syncError model err

        GotPull (Ok result) ->
            let
                next =
                    { model
                        | pullItems = result.items
                        , pullCursor = result.cursor
                        , pullCount = List.length result.items
                    }
            in
            processNextPull next

        GotPull (Err err) ->
            syncError model err


submitAuth : Model -> ( Model, Cmd Msg )
submitAuth model =
    if model.busy then
        ( model, Cmd.none )

    else
        case model.authMode of
            RegisterMode ->
                if String.isEmpty (String.trim model.loginInput) then
                    ( { model | error = "Login is required" }, Cmd.none )

                else if String.isEmpty model.passwordInput then
                    ( { model | error = "Password is required" }, Cmd.none )

                else if model.passwordInput /= model.confirmInput then
                    ( { model | error = "Passwords do not match" }, Cmd.none )

                else
                    sendCrypto
                        { model | busy = True, error = "", login = model.loginInput, password = model.passwordInput }
                        PRegister
                        "registerMaterial"
                        (E.object [ ( "password", E.string model.passwordInput ) ])

            LoginMode ->
                if String.isEmpty (String.trim model.loginInput) then
                    ( { model | error = "Login is required" }, Cmd.none )

                else if String.isEmpty model.passwordInput then
                    ( { model | error = "Password is required" }, Cmd.none )

                else
                    ( { model | busy = True, error = "", login = model.loginInput, password = model.passwordInput }
                    , Http.post
                        { url = "/api/v1/auth/hint"
                        , body = Http.jsonBody (E.object [ ( "login", E.string model.loginInput ) ])
                        , expect = Http.expectJson GotHint hintDecoder
                        }
                    )


submitForm : Model -> ( Model, Cmd Msg )
submitForm model =
    case model.editing of
        Nothing ->
            ( model, Cmd.none )

        Just form ->
            if String.isEmpty (String.trim form.title) then
                ( { model | error = "Title is required" }, Cmd.none )

            else
                beginSave model form.id (formToPayload form)


beginSave : Model -> Maybe String -> Payload -> ( Model, Cmd Msg )
beginSave model id payload =
    sendCrypto { model | editing = Nothing, error = "" } (PNowSave id payload) "now" (E.object [])


applyFileRead : FileResult -> Model -> ( Model, Cmd Msg )
applyFileRead result model =
    case model.editing of
        Just form ->
            if not (String.isEmpty result.error) then
                ( { model | error = result.error }, Cmd.none )

            else
                ( { model
                    | editing =
                        Just
                            { form
                                | binary = result.base64
                                , binaryName = result.name
                                , metadata =
                                    if String.isEmpty form.metadata then
                                        result.name

                                    else
                                        form.metadata
                            }
                  }
                , Cmd.none
                )

        Nothing ->
            ( model, Cmd.none )


generateOtp : String -> Model -> ( Model, Cmd Msg )
generateOtp id model =
    case Dict.get id model.entries of
        Just entry ->
            case entry.payload.otp of
                Just otp ->
                    sendCrypto model
                        (POtp id)
                        "otp"
                        (E.object
                            [ ( "secret", E.string otp.secret )
                            , ( "algorithm", E.string otp.algorithm )
                            , ( "digits", E.int otp.digits )
                            , ( "period", E.int otp.period )
                            , ( "counter", E.int otp.counter )
                            ]
                        )

                Nothing ->
                    ( model, Cmd.none )

        Nothing ->
            ( model, Cmd.none )


updateFormField : String -> String -> Model -> ( Model, Cmd Msg )
updateFormField key value model =
    case model.editing of
        Just form ->
            ( { model | editing = Just (setFormField key value form) }, Cmd.none )

        Nothing ->
            ( model, Cmd.none )


setFormField : String -> String -> Form -> Form
setFormField key value form =
    case key of
        "kind" ->
            { form | kind = value }

        "title" ->
            { form | title = value }

        "metadata" ->
            { form | metadata = value }

        "login" ->
            { form | login = value }

        "password" ->
            { form | password = value }

        "text" ->
            { form | text = value }

        "cardNumber" ->
            { form | cardNumber = value }

        "cardHolder" ->
            { form | cardHolder = value }

        "cardExpiry" ->
            { form | cardExpiry = value }

        "cardCvv" ->
            { form | cardCvv = value }

        "cardBank" ->
            { form | cardBank = value }

        "otpSecret" ->
            { form | otpSecret = value }

        "otpAlgorithm" ->
            { form | otpAlgorithm = value }

        "otpDigits" ->
            { form | otpDigits = value }

        "otpPeriod" ->
            { form | otpPeriod = value }

        "otpCounter" ->
            { form | otpCounter = value }

        _ ->
            form


-- CRYPTO CALLS


sendCrypto : Model -> Pending -> String -> E.Value -> ( Model, Cmd Msg )
sendCrypto model pending op payload =
    let
        id =
            model.nextId
    in
    ( { model
        | nextId = id + 1
        , pending = Dict.insert id pending model.pending
        , busy = True
        , error = ""
      }
    , cryptoRequest { id = id, op = op, payload = E.encode 0 payload }
    )


handleCrypto : Model -> Pending -> String -> ( Model, Cmd Msg )
handleCrypto model pending result =
    case pending of
        PRegister ->
            decodeOr model result
                (D.map6 Material
                    (D.field "passwordHash" D.string)
                    (D.field "kdfSalt" D.string)
                    (D.field "wrappedKey" D.string)
                    (D.field "wrapNonce" D.string)
                    (D.field "dataKey" D.string)
                    (D.field "clientId" D.string)
                )
                (\material ->
                    ( { model | passwordHash = material.passwordHash, dataKey = material.dataKey, clientId = material.clientId }
                    , Http.post
                        { url = "/api/v1/auth/register"
                        , body =
                            Http.jsonBody
                                (E.object
                                    [ ( "login", E.string model.login )
                                    , ( "password_hash", E.string material.passwordHash )
                                    , ( "kdf_salt", E.string material.kdfSalt )
                                    , ( "wrapped_key", E.string material.wrappedKey )
                                    , ( "wrap_nonce", E.string material.wrapNonce )
                                    ]
                                )
                        , expect = Http.expectJson GotRegister tokenPairDecoder
                        }
                    )
                )

        PDeriveVerifier ->
            decodeOr model result (D.field "passwordHash" D.string)
                (\hash ->
                    ( { model | passwordHash = hash }
                    , Http.post
                        { url = "/api/v1/auth/login"
                        , body = Http.jsonBody (E.object [ ( "login", E.string model.login ), ( "password_hash", E.string hash ) ])
                        , expect = Http.expectJson GotLogin loginResultDecoder
                        }
                    )
                )

        PUnwrap ->
            decodeOr model result (D.field "dataKey" D.string)
                (\dataKey ->
                    let
                        unlocked =
                            { model | dataKey = dataKey, screen = VaultScreen, passwordInput = "", password = "" }
                    in
                    if String.isEmpty model.clientId then
                        sendCrypto unlocked PClientId "newId" (E.object [])

                    else
                        startSync unlocked
                )

        PClientId ->
            decodeOr model result (D.field "id" D.string)
                (\id ->
                    let
                        next =
                            { model | clientId = id }

                        ( synced, cmd ) =
                            startSync { next | busy = True }
                    in
                    ( synced, Cmd.batch [ storeSession { clientId = synced.clientId, login = synced.login }, cmd ] )
                )

        PNowSave maybeId payload ->
            decodeOr model result (D.field "rfc3339" D.string)
                (\updatedAt ->
                    case maybeId of
                        Just id ->
                            sendCrypto model (PEncryptSave id (Just payload) updatedAt False) "encryptEntry" (encryptBody model id (Just payload) updatedAt False)

                        Nothing ->
                            sendCrypto model (PNewIdSave payload updatedAt) "newId" (E.object [])
                )

        PNewIdSave payload updatedAt ->
            decodeOr model result (D.field "id" D.string)
                (\id ->
                    sendCrypto model (PEncryptSave id (Just payload) updatedAt False) "encryptEntry" (encryptBody model id (Just payload) updatedAt False)
                )

        PEncryptSave id maybePayload updatedAt deleted ->
            decodeOr model result
                (D.map3 Encrypted
                    (D.field "ciphertext" D.string)
                    (D.field "nonce" D.string)
                    (D.field "clientUpdatedUnixMs" D.int)
                )
                (\encrypted ->
                    let
                        entry =
                            { id = id
                            , payload = Maybe.withDefault emptyPayload maybePayload
                            , updatedAt = updatedAt
                            , ciphertext = encrypted.ciphertext
                            , nonce = encrypted.nonce
                            , clientUpdatedUnixMs = encrypted.clientUpdatedUnixMs
                            , deleted = deleted
                            }

                        next =
                            { model
                                | entries = Dict.insert id entry model.entries
                                , dirty = Set.insert id model.dirty
                                , selected =
                                    if deleted then
                                        Nothing

                                    else
                                        Just id
                                , notice =
                                    if deleted then
                                        "Deleted"

                                    else
                                        "Saved"
                            }
                    in
                    startSync next
                )

        PNowDelete id ->
            decodeOr model result (D.field "rfc3339" D.string)
                (\updatedAt ->
                    sendCrypto model (PEncryptSave id Nothing updatedAt True) "encryptEntry" (encryptBody model id Nothing updatedAt True)
                )

        PDecryptConflict secret ->
            decodeOr model result decryptResultDecoder
                (\decrypted ->
                    let
                        entry =
                            entryFromSecret secret decrypted
                    in
                    processNextConflict (applyEntry model entry)
                )

        PDecryptPull secret ->
            decodeOr model result decryptResultDecoder
                (\decrypted ->
                    let
                        entry =
                            entryFromSecret secret decrypted
                    in
                    processNextPull (applyEntry model entry)
                )

        POtp id ->
            decodeOr model result
                (D.map2 OtpResult (D.field "code" D.string) (D.field "nextCounter" D.int))
                (\otpResult ->
                    let
                        withCode =
                            { model | otpCode = Just { entryId = id, code = otpResult.code } }
                    in
                    case Dict.get id withCode.entries of
                        Just entry ->
                            case entry.payload.otp of
                                Just otp ->
                                    if otpResult.nextCounter > otp.counter then
                                        let
                                            base =
                                                entry.payload

                                            updatedPayload =
                                                { base | otp = Just { otp | counter = otpResult.nextCounter } }
                                        in
                                        beginSave withCode (Just id) updatedPayload

                                    else
                                        ( withCode, Cmd.none )

                                Nothing ->
                                    ( withCode, Cmd.none )

                        Nothing ->
                            ( withCode, Cmd.none )
                )


type alias Material =
    { passwordHash : String
    , kdfSalt : String
    , wrappedKey : String
    , wrapNonce : String
    , dataKey : String
    , clientId : String
    }


type alias Encrypted =
    { ciphertext : String, nonce : String, clientUpdatedUnixMs : Int }


type alias Decrypted =
    { payload : Payload, updatedAt : String, deleted : Bool }


type alias OtpResult =
    { code : String, nextCounter : Int }


decryptResultDecoder : D.Decoder Decrypted
decryptResultDecoder =
    D.map3 Decrypted
        (D.field "payload" payloadDecoder)
        (D.field "updatedAt" D.string)
        (D.field "deleted" D.bool)


decodeOr : Model -> String -> D.Decoder a -> (a -> ( Model, Cmd Msg )) -> ( Model, Cmd Msg )
decodeOr model raw decoder onOk =
    case D.decodeString decoder raw of
        Ok value ->
            onOk value

        Err _ ->
            ( { model | busy = False, syncing = False, error = "Unexpected crypto response" }, Cmd.none )


entryFromSecret : Secret -> Decrypted -> Entry
entryFromSecret secret decrypted =
    { id = secret.id
    , payload = decrypted.payload
    , updatedAt = decrypted.updatedAt
    , ciphertext = secret.ciphertext
    , nonce = secret.nonce
    , clientUpdatedUnixMs = secret.clientUpdatedUnixMs
    , deleted = decrypted.deleted
    }


applyEntry : Model -> Entry -> Model
applyEntry model entry =
    case Dict.get entry.id model.entries of
        Just local ->
            if Set.member entry.id model.dirty && local.clientUpdatedUnixMs > entry.clientUpdatedUnixMs then
                model

            else
                { model
                    | entries = Dict.insert entry.id entry model.entries
                    , dirty = Set.remove entry.id model.dirty
                }

        Nothing ->
            { model
                | entries = Dict.insert entry.id entry model.entries
                , dirty = Set.remove entry.id model.dirty
            }


-- SYNC


startSync : Model -> ( Model, Cmd Msg )
startSync model =
    if model.syncing then
        ( model, Cmd.none )

    else if Set.isEmpty model.dirty then
        startPull model

    else
        let
            items =
                dirtyEntries model

            ids =
                List.map .id items
        in
        if List.isEmpty items then
            startPull { model | dirty = Set.empty }

        else
            ( { model | syncing = True, pushedIds = ids, error = "" }
            , authRequest
            { method = "POST"
            , headers = authHeaders model.accessToken
            , url = "/api/v1/secrets/push"
            , body = Http.jsonBody (E.object [ ( "items", E.list (secretEncoder model.clientId) items ) ])
            , expect = Http.expectJson GotPush pushResultDecoder
            }
        )


dirtyEntries : Model -> List Entry
dirtyEntries model =
    model.dirty
        |> Set.toList
        |> List.filterMap (\id -> Dict.get id model.entries)


startPull : Model -> ( Model, Cmd Msg )
startPull model =
    let
        since =
            model.cursor

        url =
            "/api/v1/secrets/pull?since="
                ++ String.fromInt since
                ++ "&limit=100"
    in
    ( { model | syncing = True, pullSince = since }
    , authRequest
        { method = "GET"
        , headers = authHeaders model.accessToken
        , url = url
        , body = Http.emptyBody
        , expect = Http.expectJson GotPull pullResultDecoder
        }
    )


authHeaders : String -> List Http.Header
authHeaders token =
    [ Http.header "Authorization" ("Bearer " ++ token) ]


authRequest :
    { method : String
    , headers : List Http.Header
    , url : String
    , body : Http.Body
    , expect : Http.Expect msg
    }
    -> Cmd msg
authRequest options =
    Http.request
        { method = options.method
        , headers = options.headers
        , url = options.url
        , body = options.body
        , expect = options.expect
        , timeout = Nothing
        , tracker = Nothing
        }


processNextConflict : Model -> ( Model, Cmd Msg )
processNextConflict model =
    case model.conflicts of
        [] ->
            startPull model

        secret :: rest ->
            sendCrypto { model | conflicts = rest } (PDecryptConflict secret) "decryptEntry" (decryptBody model secret)


processNextPull : Model -> ( Model, Cmd Msg )
processNextPull model =
    case model.pullItems of
        [] ->
            finishPull model

        secret :: rest ->
            sendCrypto { model | pullItems = rest } (PDecryptPull secret) "decryptEntry" (decryptBody model secret)


finishPull : Model -> ( Model, Cmd Msg )
finishPull model =
    let
        advanced =
            { model | cursor = max model.cursor model.pullCursor }
    in
    if model.pullCount >= 100 && model.pullCursor > model.pullSince then
        startPull advanced

    else
        let
            done =
                { advanced | syncing = False, busy = False }
        in
        if Set.isEmpty done.dirty then
            ( { done | notice = "Synced" }, Cmd.none )

        else
            startSync done


refresh : Model -> ( Model, Cmd Msg )
refresh model =
    if String.isEmpty model.refreshToken then
        toAuth model "Session expired, please log in again"

    else
        ( model
        , Http.post
            { url = "/api/v1/auth/refresh"
            , body = Http.jsonBody (E.object [ ( "refresh_token", E.string model.refreshToken ) ])
            , expect = Http.expectJson GotRefresh tokenPairDecoder
            }
        )


syncError : Model -> Http.Error -> ( Model, Cmd Msg )
syncError model err =
    if isUnauthorized err then
        refresh { model | syncing = False, busy = False }

    else
        ( { model | syncing = False, busy = False, error = httpError err }, Cmd.none )


authError : Model -> Http.Error -> ( Model, Cmd Msg )
authError model err =
    ( { model | busy = False, error = httpError err }, Cmd.none )


toAuth : Model -> String -> ( Model, Cmd Msg )
toAuth model reason =
    ( { emptyModel | loginInput = model.loginInput, clientId = model.clientId, error = reason }, Cmd.none )


httpError : Http.Error -> String
httpError err =
    case err of
        Http.BadUrl url ->
            "Bad URL: " ++ url

        Http.Timeout ->
            "Request timed out"

        Http.NetworkError ->
            "Network error"

        Http.BadStatus status ->
            "Request failed (HTTP " ++ String.fromInt status ++ ")"

        Http.BadBody body ->
            "Unexpected response: " ++ body


isUnauthorized : Http.Error -> Bool
isUnauthorized err =
    case err of
        Http.BadStatus 401 ->
            True

        _ ->
            False


nonEmpty : String -> String -> String
nonEmpty value fallback =
    if String.isEmpty value then
        fallback

    else
        value


-- FORMS


defaultForm : String -> Form
defaultForm kind =
    { id = Nothing
    , kind = kind
    , title = ""
    , metadata = ""
    , login = ""
    , password = ""
    , text = ""
    , binary = ""
    , binaryName = ""
    , cardNumber = ""
    , cardHolder = ""
    , cardExpiry = ""
    , cardCvv = ""
    , cardBank = ""
    , otpSecret = ""
    , otpAlgorithm = "SHA1"
    , otpDigits = "6"
    , otpPeriod = "30"
    , otpCounter = "0"
    }


formFromEntry : Entry -> Form
formFromEntry entry =
    let
        payload =
            entry.payload

        card =
            Maybe.withDefault { number = "", holder = "", expiry = "", cvv = "", bankName = "" } payload.card

        otp =
            Maybe.withDefault { secret = "", algorithm = "SHA1", digits = 6, period = 30, counter = 0 } payload.otp
    in
    { id = Just entry.id
    , kind = payload.kind
    , title = payload.title
    , metadata = payload.metadata
    , login = payload.login
    , password = payload.password
    , text = payload.text
    , binary = payload.binary
    , binaryName = payload.metadata
    , cardNumber = card.number
    , cardHolder = card.holder
    , cardExpiry = card.expiry
    , cardCvv = card.cvv
    , cardBank = card.bankName
    , otpSecret = otp.secret
    , otpAlgorithm = otp.algorithm
    , otpDigits = String.fromInt otp.digits
    , otpPeriod = String.fromInt otp.period
    , otpCounter = String.fromInt otp.counter
    }


formToPayload : Form -> Payload
formToPayload form =
    { kind = form.kind
    , title = form.title
    , metadata =
        if form.kind == "binary" && String.isEmpty form.metadata then
            form.binaryName

        else
            form.metadata
    , login =
        if form.kind == "credential" then
            form.login

        else
            ""
    , password =
        if form.kind == "credential" then
            form.password

        else
            ""
    , text =
        if form.kind == "text" then
            form.text

        else
            ""
    , binary =
        if form.kind == "binary" then
            form.binary

        else
            ""
    , card =
        if form.kind == "card" then
            Just
                { number = form.cardNumber
                , holder = form.cardHolder
                , expiry = form.cardExpiry
                , cvv = form.cardCvv
                , bankName = form.cardBank
                }

        else
            Nothing
    , otp =
        if form.kind == "otp" then
            Just
                { secret = form.otpSecret
                , algorithm =
                    if String.isEmpty form.otpAlgorithm then
                        "SHA1"

                    else
                        form.otpAlgorithm
                , digits = parseInt 6 form.otpDigits
                , period = parseInt 0 form.otpPeriod
                , counter = parseInt 0 form.otpCounter
                }

        else
            Nothing
    }


parseInt : Int -> String -> Int
parseInt fallback value =
    Maybe.withDefault fallback (String.toInt (String.trim value))


-- VIEW


view : Model -> Html Msg
view model =
    case model.screen of
        AuthScreen ->
            viewAuth model

        VaultScreen ->
            viewVault model


viewAuth : Model -> Html Msg
viewAuth model =
    div
        [ A.style "max-width" "360px"
        , A.style "margin" "70px auto"
        , A.style "padding" "24px"
        , A.style "border" "1px solid #334155"
        , A.style "border-radius" "12px"
        , A.style "background" "#0b1220"
        ]
        [ h1 [ A.style "margin-top" "0" ] [ text "GophKeeper" ]
        , authTabs model
        , field "Login" model.loginInput UpdateLogin
        , passwordField "Password" model.passwordInput UpdatePassword
        , if model.authMode == RegisterMode then
            passwordField "Confirm password" model.confirmInput UpdateConfirm

          else
            text ""
        , button
            [ onClick SubmitAuth
            , A.disabled model.busy
            , A.class "primary"
            , A.style "width" "100%"
            , A.style "margin-top" "8px"
            ]
            [ text
                (if model.busy then
                    "Working…"

                 else if model.authMode == RegisterMode then
                    "Create account"

                 else
                    "Unlock"
                )
            ]
        , errorView model
        , p [ A.class "muted", A.style "font-size" "12px", A.style "margin-bottom" "0" ]
            [ text "The server never sees your password or plaintext secrets." ]
        ]


authTabs : Model -> Html Msg
authTabs model =
    div [ A.style "display" "flex", A.style "gap" "8px", A.style "margin-bottom" "16px" ]
        [ tabButton (model.authMode == LoginMode) "Log in" (SetAuthMode LoginMode)
        , tabButton (model.authMode == RegisterMode) "Register" (SetAuthMode RegisterMode)
        ]


tabButton : Bool -> String -> Msg -> Html Msg
tabButton active labelText msg =
    button
        [ onClick msg
        , A.style "flex" "1"
        , A.style "background" (if active then "#2563eb" else "#1e293b")
        ]
        [ text labelText ]


viewVault : Model -> Html Msg
viewVault model =
    div [ A.style "display" "flex", A.style "height" "100vh" ]
        [ viewSidebar model
        , div [ A.style "flex" "1", A.style "padding" "24px", A.style "overflow" "auto" ]
            [ viewMainPane model ]
        ]


viewSidebar : Model -> Html Msg
viewSidebar model =
    div
        [ A.style "width" "320px"
        , A.style "border-right" "1px solid #334155"
        , A.style "padding" "16px"
        , A.style "display" "flex"
        , A.style "flex-direction" "column"
        , A.style "gap" "10px"
        ]
        [ div [ A.style "display" "flex", A.style "justify-content" "space-between", A.style "align-items" "center" ]
            [ h2 [ A.style "margin" "0", A.style "font-size" "18px" ] [ text "Vault" ]
            , span [ A.class "muted", A.style "font-size" "12px" ] [ text model.login ]
            ]
        , div [ A.style "display" "flex", A.style "gap" "8px" ]
            [ button [ onClick Sync, A.disabled (model.busy || model.syncing), A.style "flex" "1" ]
                [ text (if model.syncing then "Syncing…" else "Sync") ]
            , button [ onClick Logout, A.style "flex" "1" ] [ text "Log out" ]
            ]
        , input [ A.placeholder "Filter", A.value model.filter, onInput UpdateFilter ] []
        , button [ onClick StartAdd, A.class "primary" ] [ text "+ Add secret" ]
        , errorView model
        , viewEntryList model
        ]


viewEntryList : Model -> Html Msg
viewEntryList model =
    let
        entries =
            visibleEntries model
    in
    if List.isEmpty entries then
        p [ A.class "muted" ] [ text "No secrets yet." ]

    else
        ul [ A.style "list-style" "none", A.style "margin" "0", A.style "padding" "0", A.style "overflow" "auto" ]
            (List.map viewEntryItem entries)


viewEntryItem : Entry -> Html Msg
viewEntryItem entry =
    li
        [ onClick (SelectEntry entry.id)
        , A.style "padding" "10px"
        , A.style "border-radius" "8px"
        , A.style "cursor" "pointer"
        , A.style "border" "1px solid #1e293b"
        , A.style "margin-bottom" "6px"
        , A.style "background" "#111c2e"
        ]
        [ div [ A.style "display" "flex", A.style "justify-content" "space-between", A.style "gap" "8px" ]
            [ span [] [ text (nonEmpty entry.payload.title "(untitled)") ]
            , span [ A.class "muted", A.style "font-size" "11px" ] [ text entry.payload.kind ]
            ]
        ]


viewMainPane : Model -> Html Msg
viewMainPane model =
    case model.editing of
        Just form ->
            viewForm form

        Nothing ->
            case selectedEntry model of
                Just entry ->
                    viewDetail model entry

                Nothing ->
                    p [ A.class "muted" ] [ text "Select a secret or add a new one." ]


viewDetail : Model -> Entry -> Html Msg
viewDetail model entry =
    div []
        [ h2 [ A.style "margin-top" "0" ] [ text (nonEmpty entry.payload.title "(untitled)") ]
        , p [ A.class "muted", A.style "margin-top" "0" ] [ text (entry.payload.kind ++ " · " ++ entry.updatedAt) ]
        , viewPayload entry.payload
        , if entry.payload.kind == "otp" then
            viewOtp model entry

          else
            text ""
        , if entry.payload.kind == "binary" && not (String.isEmpty entry.payload.binary) then
            button [ onClick DownloadBinary, A.style "margin-right" "8px" ] [ text "Download file" ]

          else
            text ""
        , div [ A.style "margin-top" "20px", A.style "display" "flex", A.style "gap" "8px" ]
            [ button [ onClick StartEdit ] [ text "Edit" ]
            , button [ onClick DeleteEntry, A.class "danger" ] [ text "Delete" ]
            ]
        , errorView model
        ]


viewPayload : Payload -> Html Msg
viewPayload payload =
    div [ A.style "margin-top" "16px" ]
        ((case payload.kind of
            "credential" ->
                [ row "Login" payload.login, row "Password" payload.password ]

            "text" ->
                [ row "Text" payload.text ]

            "binary" ->
                [ row "File" (nonEmpty payload.metadata "(unnamed)")
                , row "Size (base64)" (String.fromInt (String.length payload.binary) ++ " bytes")
                ]

            "card" ->
                case payload.card of
                    Just card ->
                        [ row "Number" card.number
                        , row "Holder" card.holder
                        , row "Expiry" card.expiry
                        , row "CVV" card.cvv
                        , row "Bank" card.bankName
                        ]

                    Nothing ->
                        []

            "otp" ->
                case payload.otp of
                    Just otp ->
                        [ row "Secret" otp.secret
                        , row "Algorithm" otp.algorithm
                        , row "Digits" (String.fromInt otp.digits)
                        , row "Period" (String.fromInt otp.period)
                        ]

                    Nothing ->
                        []

            _ ->
                []
        )
            ++ [ row "Metadata" payload.metadata ]
        )


row : String -> String -> Html Msg
row name value =
    div [ A.style "display" "flex", A.style "gap" "12px", A.style "padding" "6px 0", A.style "border-bottom" "1px solid #1e293b" ]
        [ span [ A.class "muted", A.style "width" "120px", A.style "flex-shrink" "0" ] [ text name ]
        , span [ A.style "word-break" "break-all" ] [ text value ]
        ]


viewOtp : Model -> Entry -> Html Msg
viewOtp model entry =
    div [ A.style "margin-top" "16px" ]
        [ button [ onClick (GenerateOtp entry.id), A.class "primary" ] [ text "Generate code" ]
        , case model.otpCode of
            Just otpCode ->
                if otpCode.entryId == entry.id then
                    p [ A.style "font-size" "28px", A.style "letter-spacing" "4px", A.style "margin-top" "12px" ]
                        [ text otpCode.code ]

                else
                    text ""

            Nothing ->
                text ""
        ]


viewForm : Form -> Html Msg
viewForm form =
    div [ A.style "max-width" "560px" ]
        [ h2 [ A.style "margin-top" "0" ] [ text (if form.id == Nothing then "New secret" else "Edit secret") ]
        , div [ A.style "margin-bottom" "10px" ]
            [ label [ A.style "display" "block", A.style "font-size" "12px", A.style "margin-bottom" "4px" ] [ text "Type" ]
            , select [ A.value form.kind, onInput SetKind ]
                (List.map (\( value, labelText ) -> option [ A.value value ] [ text labelText ]) kindOptions)
            ]
        , field "Title" form.title (UpdateField "title")
        , field "Metadata" form.metadata (UpdateField "metadata")
        , case form.kind of
            "credential" ->
                div []
                    [ field "Login" form.login (UpdateField "login")
                    , field "Password" form.password (UpdateField "password")
                    ]

            "text" ->
                div []
                    [ label [ A.style "display" "block", A.style "font-size" "12px", A.style "margin-bottom" "4px" ] [ text "Text" ]
                    , textarea [ A.value form.text, onInput (UpdateField "text"), A.style "min-height" "160px" ] []
                    ]

            "binary" ->
                div []
                    [ label [ A.style "display" "block", A.style "font-size" "12px", A.style "margin-bottom" "4px" ]
                        [ text
                            (if String.isEmpty form.binaryName then
                                "Choose a file"
                             else
                                "Attached: " ++ form.binaryName
                            )
                        ]
                    , input [ A.type_ "file" ] []
                    ]

            "card" ->
                div []
                    [ field "Card number" form.cardNumber (UpdateField "cardNumber")
                    , field "Holder" form.cardHolder (UpdateField "cardHolder")
                    , field "Expiry" form.cardExpiry (UpdateField "cardExpiry")
                    , field "CVV" form.cardCvv (UpdateField "cardCvv")
                    , field "Bank" form.cardBank (UpdateField "cardBank")
                    ]

            "otp" ->
                div []
                    [ field "Base32 secret" form.otpSecret (UpdateField "otpSecret")
                    , field "Algorithm (SHA1/SHA256/SHA512)" form.otpAlgorithm (UpdateField "otpAlgorithm")
                    , field "Digits" form.otpDigits (UpdateField "otpDigits")
                    , field "Period (0 = HOTP)" form.otpPeriod (UpdateField "otpPeriod")
                    , field "HOTP counter" form.otpCounter (UpdateField "otpCounter")
                    ]

            _ ->
                text ""
        , div [ A.style "margin-top" "16px", A.style "display" "flex", A.style "gap" "8px" ]
            [ button [ onClick SubmitForm, A.class "primary" ] [ text "Save" ]
            , button [ onClick CancelEdit ] [ text "Cancel" ]
            ]
        ]


kindOptions : List ( String, String )
kindOptions =
    [ ( "credential", "Login / password" )
    , ( "text", "Text note" )
    , ( "binary", "File" )
    , ( "card", "Bank card" )
    , ( "otp", "One-time password" )
    ]


field : String -> String -> (String -> Msg) -> Html Msg
field labelText value onChange =
    div [ A.style "margin-bottom" "10px" ]
        [ label [ A.style "display" "block", A.style "font-size" "12px", A.style "margin-bottom" "4px" ] [ text labelText ]
        , input [ A.value value, onInput onChange ] []
        ]


passwordField : String -> String -> (String -> Msg) -> Html Msg
passwordField labelText value onChange =
    div [ A.style "margin-bottom" "10px" ]
        [ label [ A.style "display" "block", A.style "font-size" "12px", A.style "margin-bottom" "4px" ] [ text labelText ]
        , input [ A.type_ "password", A.value value, onInput onChange ] []
        ]


errorView : Model -> Html Msg
errorView model =
    div []
        [ if String.isEmpty model.error then
            text ""

          else
            p [ A.class "error" ] [ text model.error ]
        , if String.isEmpty model.notice then
            text ""

          else
            p [ A.class "notice" ] [ text model.notice ]
        ]


visibleEntries : Model -> List Entry
visibleEntries model =
    let
        needle =
            String.toLower (String.trim model.filter)
    in
    model.entries
        |> Dict.values
        |> List.filter (\entry -> not entry.deleted)
        |> List.filter
            (\entry ->
                String.isEmpty needle
                    || String.contains needle (String.toLower entry.payload.title)
                    || String.contains needle (String.toLower entry.payload.kind)
            )
        |> List.sortWith (\a b -> compare b.clientUpdatedUnixMs a.clientUpdatedUnixMs)


selectedEntry : Model -> Maybe Entry
selectedEntry model =
    model.selected
        |> Maybe.andThen (\id -> Dict.get id model.entries)
        |> Maybe.andThen
            (\entry ->
                if entry.deleted then
                    Nothing

                else
                    Just entry
            )
