import xmltodict
import pandas as pd
from thefuzz import fuzz

# Configurações de Compliance
LIMITE_VALOR_ALERTA = 10000.00  # Limite em EUR para alerta AML
SCORE_MINIMO_SANCAO = 80        # Percentagem de semelhança (0 a 100)
PAISES_ALTO_RISCO = ["IR", "KP", "SY", "MM"] # Códigos ISO de exemplo

def extrair_dados_iso20022(caminho_xml):
    with open(caminho_xml, "r", encoding="utf-8") as ficheiro:
        dados = xmltodict.parse(ficheiro.read())

    # Navegar na estrutura padrão pacs.008
    raiz = dados["Document"]["FIToFICstmrCdtTrf"]
    cabecalho = raiz["GrpHdr"]
    tx = raiz["CdtTrfTxInf"]

    transacao = {
        "msg_id": cabecalho["MsgId"],
        "e2e_id": tx["PmtId"]["EndToEndId"],
        "montante": float(tx["IntrBkSttlmAmt"]["#text"]),
        "moeda": tx["IntrBkSttlmAmt"]["@Ccy"],
        "ordenante": tx["Dbtr"]["Nm"],
        "pais_ordenante": tx["Dbtr"]["PstlAdr"]["Ctry"],
        "iban_ordenante": tx["DbtrAcct"]["Id"]["IBAN"],
        "beneficiario": tx["Cdtr"]["Nm"],
        "pais_beneficiario": tx["Cdtr"]["PstlAdr"]["Ctry"],
        "iban_beneficiario": tx["CdtrAcct"]["Id"]["IBAN"],
        "descritivo": tx.get("RmtInf", {}).get("Ustrd", "")
    }
    return transacao

def verificar_sancoes(nome_analisar, df_sancoes):
    alertas = []
    nome_limpo = nome_analisar.upper().strip()

    for _, linha in df_sancoes.iterrows():
        nome_sancionado = str(linha["nome"]).upper().strip()
        # token_set_ratio ignora a ordem das palavras e iniciais
        similaridade = fuzz.token_set_ratio(nome_limpo, nome_sancionado)

        if similaridade >= SCORE_MINIMO_SANCAO:
            alertas.append(
                f"Match de Sanção ({similaridade}%): '{nome_analisar}' ~ '{linha['nome']}' [{linha['lista']}]"
            )
    return alertas

def analisar_transacao(tx, df_sancoes):
    alertas_totais = []

    # 1. Screening de Sanções (Ordenante e Beneficiário)
    alertas_totais.extend(verificar_sancoes(tx["ordenante"], df_sancoes))
    alertas_totais.extend(verificar_sancoes(tx["beneficiario"], df_sancoes))

    # 2. Regra AML: Montante elevado
    if tx["montante"] >= LIMITE_VALOR_ALERTA:
        alertas_totais.append(
            f"Alerta AML (Valor): Montante de {tx['montante']} {tx['moeda']} excede o limite de {LIMITE_VALOR_ALERTA} EUR."
        )

    # 3. Regra AML: Jurisdição de alto risco
    if tx["pais_beneficiario"] in PAISES_ALTO_RISCO or tx["pais_ordenante"] in PAISES_ALTO_RISCO:
        alertas_totais.append("Alerta AML (País): Envolvimento de jurisdição de alto risco.")

    return alertas_totais

if __name__ == "__main__":
    print("=== A INICIAR MOTOR DE COMPLIANCE SEPA / SWIFT ===\n")
    
    lista_sancoes = pd.read_csv("lista_sancoes.csv")
    transacao = extrair_dados_iso20022("mensagem_sepa.xml")

    print(f"ID Mensagem : {transacao['msg_id']}")
    print(f"Ordenante   : {transacao['ordenante']} ({transacao['iban_ordenante']})")
    print(f"Beneficiário: {transacao['beneficiario']} ({transacao['iban_beneficiario']})")
    print(f"Montante    : {transacao['montante']} {transacao['moeda']}\n")

    alertas = analisar_transacao(transacao, lista_sancoes)

    if alertas:
        print("VEREDITO: BLOQUEADA PARA REVISÃO MANUAL")
        for alerta in alertas:
            print(f" -> {alerta}")
    else:
        print("VEREDITO: APROVADA AUTOMATICAMENTE")
